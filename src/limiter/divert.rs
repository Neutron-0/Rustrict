use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

pub static LIMITER_ACTIVATION_COUNT: AtomicU64 = AtomicU64::new(0);

pub fn limiter_activation_count() -> u64 {
    LIMITER_ACTIVATION_COUNT.load(Ordering::SeqCst)
}

pub fn reset_limiter_activation_count() {
    LIMITER_ACTIVATION_COUNT.store(0, Ordering::SeqCst);
}

use crate::limiter::fault::FaultProfile;
use crate::limiter::token_bucket::{SharedTokenBucket, TokenResult};
use crate::monitor::{
    FlowDirection, FlowKey, FlowStats, FlowTracker, InspectionMetricsSnapshot, InspectionPipeline,
    QuicDissector, TcpFlowId, TcpHandshakeReassembler,
};
use crate::server::{ConnectionTupleKey, CorrelationEngine};
use crate::types::{BitRate, Direction};

#[derive(Clone)]
pub struct HostLimitRule {
    pub direction: Direction,
    pub rate: Option<BitRate>,
    pub blocked: bool,
    pub ul_bucket: Option<Arc<SharedTokenBucket>>,
    pub dl_bucket: Option<Arc<SharedTokenBucket>>,
}

pub type WinDivertCloseFn = unsafe extern "system" fn(handle: *mut std::ffi::c_void) -> i32;
pub type WinDivertShutdownFn =
    unsafe extern "system" fn(handle: *mut std::ffi::c_void, how: u32) -> i32;

#[derive(Clone, Copy)]
pub struct WinDivertHandle(pub *mut std::ffi::c_void);
unsafe impl Send for WinDivertHandle {}
unsafe impl Sync for WinDivertHandle {}

pub static QUEUE_DROP_COUNT: AtomicU64 = AtomicU64::new(0);
pub static POLICY_DROP_COUNT: AtomicU64 = AtomicU64::new(0);
pub static SEND_OK_COUNT: AtomicU64 = AtomicU64::new(0);
pub static SEND_ERROR_COUNT: AtomicU64 = AtomicU64::new(0);
pub static SEND_PARTIAL_COUNT: AtomicU64 = AtomicU64::new(0);
pub static DELAYED_SEND_ERROR_COUNT: AtomicU64 = AtomicU64::new(0);
pub static LAST_SEND_ERROR_CODE: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0);
static LAST_SEND_ERROR_LOG_SECS: AtomicU64 = AtomicU64::new(0);
pub static LAST_OPENED_FILTER: parking_lot::Mutex<Option<String>> = parking_lot::Mutex::new(None);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ForwardingMetricsSnapshot {
    pub send_ok: u64,
    pub send_errors: u64,
    pub send_partial: u64,
    pub delayed_send_errors: u64,
    pub delayed_queue_drops: u64,
    pub policy_drops: u64,
    pub last_send_error_code: u32,
}

#[derive(Default)]
pub struct SendCounters {
    pub send_ok: AtomicU64,
    pub send_errors: AtomicU64,
    pub send_partial: AtomicU64,
    pub delayed_send_errors: AtomicU64,
    pub last_send_error_code: std::sync::atomic::AtomicU32,
    pub last_log_secs: AtomicU64,
    pub log_count: AtomicU64,
}

pub fn forwarding_metrics_snapshot() -> ForwardingMetricsSnapshot {
    ForwardingMetricsSnapshot {
        send_ok: SEND_OK_COUNT.load(Ordering::Relaxed),
        send_errors: SEND_ERROR_COUNT.load(Ordering::Relaxed),
        send_partial: SEND_PARTIAL_COUNT.load(Ordering::Relaxed),
        delayed_send_errors: DELAYED_SEND_ERROR_COUNT.load(Ordering::Relaxed),
        delayed_queue_drops: QUEUE_DROP_COUNT.load(Ordering::Relaxed),
        policy_drops: POLICY_DROP_COUNT.load(Ordering::Relaxed),
        last_send_error_code: LAST_SEND_ERROR_CODE.load(Ordering::Relaxed),
    }
}

/// Evaluates a packet send operation, verifying both return status and sent byte count,
/// updating atomic counters, and rate-limiting error logs to at most once per 5 seconds.
pub fn send_packet_checked_with<F>(
    expected_len: u32,
    is_delayed: bool,
    counters: Option<&SendCounters>,
    send_op: F,
) -> bool
where
    F: FnOnce(&mut u32) -> (i32, u32),
{
    let mut sent_len: u32 = 0;
    let (res, err_code) = send_op(&mut sent_len);
    if res != 0 && sent_len == expected_len {
        SEND_OK_COUNT.fetch_add(1, Ordering::Relaxed);
        if let Some(c) = counters {
            c.send_ok.fetch_add(1, Ordering::Relaxed);
        }
        return true;
    }

    if res == 0 {
        SEND_ERROR_COUNT.fetch_add(1, Ordering::Relaxed);
        LAST_SEND_ERROR_CODE.store(err_code, Ordering::Relaxed);
        if is_delayed {
            DELAYED_SEND_ERROR_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(c) = counters {
            c.send_errors.fetch_add(1, Ordering::Relaxed);
            c.last_send_error_code.store(err_code, Ordering::Relaxed);
            if is_delayed {
                c.delayed_send_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    } else {
        // WinDivertSend returned nonzero but transmitted fewer/different bytes than expected.
        SEND_PARTIAL_COUNT.fetch_add(1, Ordering::Relaxed);
        SEND_ERROR_COUNT.fetch_add(1, Ordering::Relaxed);
        if is_delayed {
            DELAYED_SEND_ERROR_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(c) = counters {
            c.send_partial.fetch_add(1, Ordering::Relaxed);
            c.send_errors.fetch_add(1, Ordering::Relaxed);
            if is_delayed {
                c.delayed_send_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let last_log = counters
        .map(|c| c.last_log_secs.load(Ordering::Relaxed))
        .unwrap_or_else(|| LAST_SEND_ERROR_LOG_SECS.load(Ordering::Relaxed));

    if now_secs.saturating_sub(last_log) >= 5 {
        let swapped = if let Some(c) = counters {
            c.last_log_secs
                .compare_exchange(last_log, now_secs, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        } else {
            LAST_SEND_ERROR_LOG_SECS
                .compare_exchange(last_log, now_secs, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        };
        if swapped {
            if let Some(c) = counters {
                c.log_count.fetch_add(1, Ordering::Relaxed);
            }
            if res == 0 {
                eprintln!(
                    "[WARN] WinDivertSend{} failed (Win32 error {}, expected {} bytes).",
                    if is_delayed { " (delayed)" } else { "" },
                    err_code,
                    expected_len
                );
            } else {
                eprintln!(
                    "[WARN] WinDivertSend{} partial/mismatched send ({} of {} bytes).",
                    if is_delayed { " (delayed)" } else { "" },
                    sent_len,
                    expected_len
                );
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
unsafe fn send_packet_checked(
    send_fn: unsafe extern "system" fn(
        *mut std::ffi::c_void,
        *const u8,
        u32,
        *mut u32,
        *const u8,
    ) -> i32,
    handle: *mut std::ffi::c_void,
    pkt_ptr: *const u8,
    pkt_len: u32,
    addr_ptr: *const u8,
    is_delayed: bool,
) -> bool {
    send_packet_checked_with(pkt_len, is_delayed, None, |sent_len| {
        let res = send_fn(handle, pkt_ptr, pkt_len, sent_len as *mut u32, addr_ptr);
        let err = if res == 0 {
            windows_sys::Win32::Foundation::GetLastError()
        } else {
            0
        };
        (res, err)
    })
}

pub fn queue_drop_count() -> u64 {
    QUEUE_DROP_COUNT.load(Ordering::SeqCst)
}

pub fn policy_drop_count() -> u64 {
    POLICY_DROP_COUNT.load(Ordering::SeqCst)
}

pub fn last_opened_filter() -> Option<String> {
    LAST_OPENED_FILTER.lock().clone()
}

/// Waits for a WinDivert worker to finish, bounded so a worker stuck inside the driver cannot
/// hang the caller forever. A worker that misses the deadline is detached, not leaked.
fn join_worker(handle: thread::JoinHandle<()>) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !handle.is_finished() {
        if Instant::now() >= deadline {
            eprintln!(
                "[WARN] WinDivert worker did not exit within 2s; detaching it instead of blocking."
            );
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let _ = handle.join();
}

/// Constructs a targeted WinDivert filter expression matching only managed IPv4 targets.
/// Prevents global system-wide diversion of unrelated Hyper-V, VPN, or ICS traffic.
pub fn build_target_filter(ips: &[Ipv4Addr]) -> String {
    build_target_filter_dual(ips, &[])
}

/// Constructs a targeted WinDivert filter expression matching managed IPv4 and IPv6 targets.
pub fn build_target_filter_dual(v4_ips: &[Ipv4Addr], v6_ips: &[Ipv6Addr]) -> String {
    if v4_ips.is_empty() && v6_ips.is_empty() {
        return "false".to_string();
    }
    let mut clauses: Vec<String> = v4_ips
        .iter()
        .map(|ip| format!("(ip.SrcAddr == {} or ip.DstAddr == {})", ip, ip))
        .collect();
    for ip6 in v6_ips {
        clauses.push(format!(
            "(ipv6.SrcAddr == {} or ipv6.DstAddr == {})",
            ip6, ip6
        ));
    }
    clauses.join(" or ")
}

#[derive(Clone)]
pub struct TrafficLimiter {
    rules: Arc<RwLock<HashMap<Ipv4Addr, HostLimitRule>>>,
    rules_v6: Arc<RwLock<HashMap<Ipv6Addr, HostLimitRule>>>,
    fault_profiles: Arc<RwLock<HashMap<Ipv4Addr, FaultProfile>>>,
    inspected_hosts: Arc<RwLock<HashSet<Ipv4Addr>>>,
    inspected_v6_hosts: Arc<RwLock<HashSet<Ipv6Addr>>>,
    has_faults: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    dry_run: Arc<AtomicBool>,
    filter_reload: Arc<AtomicBool>,
    active_handle:
        Arc<parking_lot::Mutex<Option<(WinDivertHandle, WinDivertCloseFn, WinDivertShutdownFn)>>>,
    flow_tracker: Arc<RwLock<FlowTracker>>,
    meter: Arc<crate::monitor::BandwidthMeter>,
    dns_engine: Arc<parking_lot::Mutex<crate::defense::DnsAnomalyEngine>>,
    dns_alerts: Arc<parking_lot::Mutex<Vec<crate::defense::DnsAnomalyAlert>>>,
    tls_reassembler: Arc<parking_lot::Mutex<TcpHandshakeReassembler>>,
    correlation: Arc<RwLock<Option<Arc<CorrelationEngine>>>>,
    inspection_pipeline: Arc<InspectionPipeline>,
    /// Join handle of the WinDivert worker. `stop()` and a restarting `start_worker()` use it
    /// to wait until the previous worker has closed its handle and left WinDivert.
    worker_handle: Arc<parking_lot::Mutex<Option<thread::JoinHandle<()>>>>,
    owner_token: Arc<()>,
}

impl Default for TrafficLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficLimiter {
    pub fn new() -> Self {
        let rules = Arc::new(RwLock::new(HashMap::new()));
        let rules_v6 = Arc::new(RwLock::new(HashMap::new()));
        let fault_profiles = Arc::new(RwLock::new(HashMap::new()));
        let inspected_hosts = Arc::new(RwLock::new(HashSet::new()));
        let inspected_v6_hosts = Arc::new(RwLock::new(HashSet::new()));
        let flow_tracker = Arc::new(RwLock::new(FlowTracker::new(120)));
        let dns_engine = Arc::new(parking_lot::Mutex::new(
            crate::defense::DnsAnomalyEngine::new(4.0, 50),
        ));
        let dns_alerts = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let tls_reassembler = Arc::new(parking_lot::Mutex::new(TcpHandshakeReassembler::new(
            1024,
            16_384,
            Duration::from_secs(10),
        )));
        let correlation = Arc::new(RwLock::new(Some(Arc::new(CorrelationEngine::new(
            Default::default(),
            None,
        )))));

        let p_rules = Arc::clone(&rules);
        let p_rules_v6 = Arc::clone(&rules_v6);
        let p_faults = Arc::clone(&fault_profiles);
        let p_inspected = Arc::clone(&inspected_hosts);
        let p_inspected_v6 = Arc::clone(&inspected_v6_hosts);
        let p_tracker = Arc::clone(&flow_tracker);
        let p_dns_engine = Arc::clone(&dns_engine);
        let p_dns_alerts = Arc::clone(&dns_alerts);
        let p_tls = Arc::clone(&tls_reassembler);
        let p_corr = Arc::clone(&correlation);

        let inspection_pipeline = Arc::new(InspectionPipeline::new(2048, move |pkt, metrics| {
            if pkt.data.len() < 20 {
                metrics.record_malformed();
                return;
            }
            let version = (pkt.data[0] >> 4) & 0x0f;
            let corr_guard = p_corr.read().clone();
            if version == 4 {
                let managed_ips = collect_target_ips(&p_rules, &p_faults, &p_inspected);
                observe_ipv4_slice(
                    &pkt.data,
                    &p_tracker,
                    &managed_ips,
                    &p_dns_engine,
                    &p_dns_alerts,
                    &p_tls,
                    corr_guard.as_deref(),
                );
            } else if version == 6 && pkt.data.len() >= 40 {
                let managed_v6 = collect_v6_target_ips(&p_rules_v6, &p_inspected_v6);
                if !observe_ipv6_slice(
                    &pkt.data,
                    &p_tracker,
                    &managed_v6,
                    &p_dns_engine,
                    &p_dns_alerts,
                    &p_tls,
                    corr_guard.as_deref(),
                ) {
                    metrics.record_malformed();
                }
            } else {
                metrics.record_malformed();
            }
        }));

        if let Some(ref engine) = *correlation.read() {
            engine.attach_inspection_metrics(inspection_pipeline.metrics());
        }

        Self {
            rules,
            rules_v6,
            fault_profiles,
            inspected_hosts,
            inspected_v6_hosts,
            has_faults: Arc::new(AtomicBool::new(false)),
            running: Arc::new(AtomicBool::new(false)),
            dry_run: Arc::new(AtomicBool::new(false)),
            filter_reload: Arc::new(AtomicBool::new(false)),
            active_handle: Arc::new(parking_lot::Mutex::new(None)),
            flow_tracker,
            meter: Arc::new(crate::monitor::BandwidthMeter::new()),
            dns_engine,
            dns_alerts,
            tls_reassembler,
            correlation,
            inspection_pipeline,
            worker_handle: Arc::new(parking_lot::Mutex::new(None)),
            owner_token: Arc::new(()),
        }
    }

    pub fn set_dry_run_for_testing(&self, dry: bool) {
        self.dry_run.store(dry, Ordering::SeqCst);
    }

    pub fn ensure_started(&self) -> Result<(), String> {
        if self.dry_run.load(Ordering::Relaxed) {
            return Ok(());
        }
        if self.running.load(Ordering::SeqCst) {
            return Ok(());
        }

        let status = crate::platform::check_environment();
        if !status.windivert_available {
            return Err(format!(
                "WinDivert packet filtering driver is unavailable: {}",
                status.windivert_details
            ));
        }

        self.start_worker();
        for _ in 0..15 {
            if self.active_handle.lock().is_some() {
                return Ok(());
            }
            if !self.running.load(Ordering::SeqCst) {
                return Err("WinDivert kernel handle could not be opened".into());
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        if self.running.load(Ordering::SeqCst) && self.active_handle.lock().is_some() {
            Ok(())
        } else {
            // `running` is set before WinDivertOpen is attempted, so a timeout
            // with no handle must be reported as a failure, never as success.
            Err("WinDivert kernel filter initialization timed out".into())
        }
    }

    pub fn reload_filter(&self) {
        if self.running.load(Ordering::SeqCst) {
            // Wake the worker so it can reopen with the current target set.
            // The worker owns the handle: it closes the old handle only after its
            // blocked WinDivertRecv has returned, then reopens with the new filter.
            // We must not close beneath a blocked recv here, but we MUST signal
            // WinDivertShutdown so WinDivertRecv unblocks immediately when a new
            // target is added or removed.
            self.filter_reload.store(true, Ordering::SeqCst);
            if let Some((h, _close_fn, shutdown_fn)) = self.active_handle.lock().as_ref() {
                unsafe {
                    shutdown_fn(h.0, 3);
                }
            }
        } else if self.dry_run.load(Ordering::Relaxed) {
            let ips = collect_target_ips(&self.rules, &self.fault_profiles, &self.inspected_hosts);
            let v6_ips = collect_v6_target_ips(&self.rules_v6, &self.inspected_v6_hosts);
            *LAST_OPENED_FILTER.lock() = Some(build_target_filter_dual(&ips, &v6_ips));
        }
    }

    pub fn dns_alerts(&self) -> Vec<crate::defense::DnsAnomalyAlert> {
        self.dns_alerts.lock().clone()
    }

    pub fn drain_dns_alerts(&self) -> Vec<crate::defense::DnsAnomalyAlert> {
        let mut guard = self.dns_alerts.lock();
        std::mem::take(&mut *guard)
    }

    /// Accessor for the active bandwidth rate & volume meter.
    pub fn meter(&self) -> &Arc<crate::monitor::BandwidthMeter> {
        &self.meter
    }

    /// Attaches a shared `CorrelationEngine` (e.g. wired to the Axum `EventBus`).
    pub fn attach_correlation_engine(&self, engine: Arc<CorrelationEngine>) {
        engine.attach_inspection_metrics(self.inspection_pipeline.metrics());
        *self.correlation.write() = Some(engine);
    }

    pub fn correlation_engine(&self) -> Option<Arc<CorrelationEngine>> {
        self.correlation.read().clone()
    }

    /// Observes a raw IPv4 or IPv6 packet slice and updates the stateful flow/correlation tables.
    pub fn observe_packet(&self, pkt: &[u8]) {
        if pkt.is_empty() {
            return;
        }
        let version = (pkt[0] >> 4) & 0x0f;
        let corr = self.correlation.read().clone();
        if version == 4 {
            let managed_ips =
                collect_target_ips(&self.rules, &self.fault_profiles, &self.inspected_hosts);
            observe_ipv4_slice(
                pkt,
                &self.flow_tracker,
                &managed_ips,
                &self.dns_engine,
                &self.dns_alerts,
                &self.tls_reassembler,
                corr.as_deref(),
            );
        } else if version == 6 {
            let managed_v6 = collect_v6_target_ips(&self.rules_v6, &self.inspected_v6_hosts);
            let _ = observe_ipv6_slice(
                pkt,
                &self.flow_tracker,
                &managed_v6,
                &self.dns_engine,
                &self.dns_alerts,
                &self.tls_reassembler,
                corr.as_deref(),
            );
        }
    }

    /// Enqueues a packet into the bounded asynchronous inspection pipeline (non-blocking).
    pub fn enqueue_inspection(&self, pkt: &[u8]) -> bool {
        self.inspection_pipeline.try_enqueue(pkt)
    }

    /// Returns bounded inspection queue health metrics.
    pub fn inspection_metrics(&self) -> InspectionMetricsSnapshot {
        self.inspection_pipeline.snapshot_metrics()
    }

    /// Returns a snapshot of currently tracked active 5-tuple flows.
    pub fn snapshot_flows(&self) -> Vec<(FlowKey, FlowStats)> {
        self.flow_tracker.read().active_flows()
    }

    pub fn limit(&self, ip: Ipv4Addr, direction: Direction, rate: BitRate) -> Result<(), String> {
        let ul_bucket = if direction.includes_outgoing() {
            Some(Arc::new(SharedTokenBucket::new(rate.0, None)))
        } else {
            None
        };

        let dl_bucket = if direction.includes_incoming() {
            Some(Arc::new(SharedTokenBucket::new(rate.0, None)))
        } else {
            None
        };

        let rule = HostLimitRule {
            direction,
            rate: Some(rate),
            blocked: false,
            ul_bucket,
            dl_bucket,
        };

        let was_running = self.running.load(Ordering::SeqCst);
        self.rules.write().insert(ip, rule);
        self.meter.register_host(ip);
        LIMITER_ACTIVATION_COUNT.fetch_add(1, Ordering::SeqCst);

        if let Err(e) = self.ensure_started() {
            self.rules.write().remove(&ip);
            if !self.fault_profiles.read().contains_key(&ip)
                && !self.inspected_hosts.read().contains(&ip)
            {
                self.meter.unregister_host(&ip);
            }
            return Err(e);
        }
        if was_running || self.dry_run.load(Ordering::Relaxed) {
            self.reload_filter();
        }
        Ok(())
    }

    pub fn block(&self, ip: Ipv4Addr, direction: Direction) -> Result<(), String> {
        let rule = HostLimitRule {
            direction,
            rate: None,
            blocked: true,
            ul_bucket: None,
            dl_bucket: None,
        };

        let was_running = self.running.load(Ordering::SeqCst);
        self.rules.write().insert(ip, rule);
        self.meter.register_host(ip);
        LIMITER_ACTIVATION_COUNT.fetch_add(1, Ordering::SeqCst);

        if let Err(e) = self.ensure_started() {
            self.rules.write().remove(&ip);
            if !self.fault_profiles.read().contains_key(&ip)
                && !self.inspected_hosts.read().contains(&ip)
            {
                self.meter.unregister_host(&ip);
            }
            return Err(e);
        }
        if was_running || self.dry_run.load(Ordering::Relaxed) {
            self.reload_filter();
        }
        Ok(())
    }

    pub fn unlimit(&self, ip: &Ipv4Addr) {
        self.rules.write().remove(ip);
        let mut fp = self.fault_profiles.write();
        fp.remove(ip);
        self.has_faults.store(!fp.is_empty(), Ordering::Relaxed);
        drop(fp);
        if !self.inspected_hosts.read().contains(ip) {
            self.meter.unregister_host(ip);
        }
        if self.rules.read().is_empty()
            && self.fault_profiles.read().is_empty()
            && self.inspected_hosts.read().is_empty()
        {
            self.stop();
        } else {
            self.reload_filter();
        }
    }

    /// Enrolls an explicitly authorized managed device for gateway inspection
    /// without applying any bandwidth limit or traffic block.
    pub fn inspect(&self, ip: Ipv4Addr) -> Result<(), String> {
        let was_running = self.running.load(Ordering::SeqCst);
        self.inspected_hosts.write().insert(ip);
        self.meter.register_host(ip);
        LIMITER_ACTIVATION_COUNT.fetch_add(1, Ordering::SeqCst);

        if let Err(e) = self.ensure_started() {
            self.inspected_hosts.write().remove(&ip);
            if !self.rules.read().contains_key(&ip) && !self.fault_profiles.read().contains_key(&ip)
            {
                self.meter.unregister_host(&ip);
            }
            return Err(e);
        }
        if was_running || self.dry_run.load(Ordering::Relaxed) {
            self.reload_filter();
        }
        Ok(())
    }

    /// Removes a device from gateway inspection scope; preserves any active limit/block/fault rules.
    pub fn uninspect(&self, ip: &Ipv4Addr) {
        self.inspected_hosts.write().remove(ip);
        if !self.rules.read().contains_key(ip) && !self.fault_profiles.read().contains_key(ip) {
            self.meter.unregister_host(ip);
        }
        if self.rules.read().is_empty()
            && self.fault_profiles.read().is_empty()
            && self.inspected_hosts.read().is_empty()
        {
            self.stop();
        } else {
            self.reload_filter();
        }
    }

    pub fn is_inspected(&self, ip: &Ipv4Addr) -> bool {
        self.inspected_hosts.read().contains(ip)
    }

    pub fn inspected_ips(&self) -> Vec<Ipv4Addr> {
        let mut ips: Vec<Ipv4Addr> = self.inspected_hosts.read().iter().copied().collect();
        ips.sort();
        ips
    }

    /// Enrolls an explicitly authorized IPv6 address for gateway inspection.
    pub fn inspect_v6(&self, ip: Ipv6Addr) -> Result<(), String> {
        let was_running = self.running.load(Ordering::SeqCst);
        self.inspected_v6_hosts.write().insert(ip);
        LIMITER_ACTIVATION_COUNT.fetch_add(1, Ordering::SeqCst);

        if let Err(e) = self.ensure_started() {
            self.inspected_v6_hosts.write().remove(&ip);
            return Err(e);
        }
        if was_running || self.dry_run.load(Ordering::Relaxed) {
            self.reload_filter();
        }
        Ok(())
    }

    pub fn uninspect_v6(&self, ip: &Ipv6Addr) {
        self.inspected_v6_hosts.write().remove(ip);
        if self.rules.read().is_empty()
            && self.rules_v6.read().is_empty()
            && self.fault_profiles.read().is_empty()
            && self.inspected_hosts.read().is_empty()
            && self.inspected_v6_hosts.read().is_empty()
        {
            self.stop();
        } else {
            self.reload_filter();
        }
    }

    pub fn inspected_v6_ips(&self) -> Vec<Ipv6Addr> {
        let mut ips: Vec<Ipv6Addr> = self.inspected_v6_hosts.read().iter().copied().collect();
        ips.sort();
        ips
    }

    /// Applies a token-bucket rate limit to an authorized IPv6 host in the forwarding path.
    pub fn limit_v6(
        &self,
        ip: Ipv6Addr,
        direction: Direction,
        rate: BitRate,
    ) -> Result<(), String> {
        let ul_bucket = if direction.includes_outgoing() {
            Some(Arc::new(SharedTokenBucket::new(rate.0, None)))
        } else {
            None
        };
        let dl_bucket = if direction.includes_incoming() {
            Some(Arc::new(SharedTokenBucket::new(rate.0, None)))
        } else {
            None
        };
        let was_running = self.running.load(Ordering::SeqCst);
        self.rules_v6.write().insert(
            ip,
            HostLimitRule {
                direction,
                rate: Some(rate),
                blocked: false,
                ul_bucket,
                dl_bucket,
            },
        );
        LIMITER_ACTIVATION_COUNT.fetch_add(1, Ordering::SeqCst);
        if let Err(e) = self.ensure_started() {
            self.rules_v6.write().remove(&ip);
            return Err(e);
        }
        if was_running || self.dry_run.load(Ordering::Relaxed) {
            self.reload_filter();
        }
        Ok(())
    }

    /// Blocks traffic to/from an authorized IPv6 host in the forwarding path.
    pub fn block_v6(&self, ip: Ipv6Addr) -> Result<(), String> {
        let was_running = self.running.load(Ordering::SeqCst);
        self.rules_v6.write().insert(
            ip,
            HostLimitRule {
                direction: Direction::Both,
                rate: None,
                blocked: true,
                ul_bucket: None,
                dl_bucket: None,
            },
        );
        LIMITER_ACTIVATION_COUNT.fetch_add(1, Ordering::SeqCst);
        if let Err(e) = self.ensure_started() {
            self.rules_v6.write().remove(&ip);
            return Err(e);
        }
        if was_running || self.dry_run.load(Ordering::Relaxed) {
            self.reload_filter();
        }
        Ok(())
    }

    /// Removes any active IPv6 shaping/block rule for `ip`.
    pub fn unlimit_v6(&self, ip: &Ipv6Addr) {
        self.rules_v6.write().remove(ip);
        if self.rules.read().is_empty()
            && self.rules_v6.read().is_empty()
            && self.fault_profiles.read().is_empty()
            && self.inspected_hosts.read().is_empty()
            && self.inspected_v6_hosts.read().is_empty()
        {
            self.stop();
        } else {
            self.reload_filter();
        }
    }

    /// Evaluates the forwarding decision for a raw IPv6 packet against current `rules_v6`.
    pub fn evaluate_v6_packet_forwarding(&self, pkt: &[u8]) -> ForwardingDecision {
        let map = self.rules_v6.read();
        evaluate_v6_forwarding_decision(pkt, &map)
    }

    pub fn set_fault(&self, ip: Ipv4Addr, profile: FaultProfile) -> Result<(), String> {
        let was_running = self.running.load(Ordering::SeqCst);
        self.fault_profiles.write().insert(ip, profile);
        self.has_faults.store(true, Ordering::Relaxed);
        self.meter.register_host(ip);
        LIMITER_ACTIVATION_COUNT.fetch_add(1, Ordering::SeqCst);
        if let Err(e) = self.ensure_started() {
            self.fault_profiles.write().remove(&ip);
            self.has_faults
                .store(!self.fault_profiles.read().is_empty(), Ordering::Relaxed);
            if !self.rules.read().contains_key(&ip) {
                self.meter.unregister_host(&ip);
            }
            return Err(e);
        }
        if was_running || self.dry_run.load(Ordering::Relaxed) {
            self.reload_filter();
        }
        Ok(())
    }

    pub fn clear_fault(&self, ip: &Ipv4Addr) {
        let mut fp = self.fault_profiles.write();
        fp.remove(ip);
        self.has_faults.store(!fp.is_empty(), Ordering::Relaxed);
        drop(fp);
        if self.rules.read().is_empty()
            && self.fault_profiles.read().is_empty()
            && self.inspected_hosts.read().is_empty()
        {
            self.stop();
        } else {
            self.reload_filter();
        }
    }

    pub fn get_fault(&self, ip: &Ipv4Addr) -> Option<FaultProfile> {
        self.fault_profiles.read().get(ip).cloned()
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some((h, _close_fn, shutdown_fn)) = self.active_handle.lock().take() {
            // Signal the worker to unblock; it owns the close.
            unsafe {
                shutdown_fn(h.0, 3);
            }
        }
        // Wait for the worker to finish: it closes its handle, drains the pacing worker and
        // frees WinDivert on the way out. Returning before that let a restart spawn a second
        // worker that could unload the DLL while the old thread was still inside it.
        if let Some(handle) = self.worker_handle.lock().take() {
            join_worker(handle);
        }
        *LAST_OPENED_FILTER.lock() = Some("false".to_string());
    }

    fn start_worker(&self) {
        if self.running.swap(true, Ordering::SeqCst) {
            return; // Already running
        }

        // `running` was false, so any registered worker is on its way out; a concurrent stop()
        // on another thread may not have joined it yet. Clear the pending reload so that worker
        // cannot reopen a filter and keep running while we wait, then reap it before loading
        // WinDivert in a new thread.
        self.filter_reload.store(false, Ordering::SeqCst);
        if let Some(previous) = self.worker_handle.lock().take() {
            join_worker(previous);
        }

        let rules = Arc::clone(&self.rules);
        let rules_v6 = Arc::clone(&self.rules_v6);
        let fault_profiles = Arc::clone(&self.fault_profiles);
        let inspected_hosts = Arc::clone(&self.inspected_hosts);
        let inspected_v6_hosts = Arc::clone(&self.inspected_v6_hosts);
        let has_faults = Arc::clone(&self.has_faults);
        let running = Arc::clone(&self.running);
        let filter_reload = Arc::clone(&self.filter_reload);
        let active_handle = Arc::clone(&self.active_handle);
        let meter = Arc::clone(&self.meter);
        let inspection_pipeline = Arc::clone(&self.inspection_pipeline);

        let handle = thread::spawn(move || {
            run_windivert_loop(
                rules,
                rules_v6,
                fault_profiles,
                inspected_hosts,
                inspected_v6_hosts,
                has_faults,
                running,
                filter_reload,
                active_handle,
                meter,
                inspection_pipeline,
            );
        });
        *self.worker_handle.lock() = Some(handle);
    }
}

fn collect_target_ips(
    rules: &RwLock<HashMap<Ipv4Addr, HostLimitRule>>,
    fault_profiles: &RwLock<HashMap<Ipv4Addr, FaultProfile>>,
    inspected_hosts: &RwLock<HashSet<Ipv4Addr>>,
) -> Vec<Ipv4Addr> {
    let mut seen = HashSet::new();
    let mut ips = Vec::new();
    for ip in rules.read().keys() {
        if seen.insert(*ip) {
            ips.push(*ip);
        }
    }
    for ip in fault_profiles.read().keys() {
        if seen.insert(*ip) {
            ips.push(*ip);
        }
    }
    for ip in inspected_hosts.read().iter() {
        if seen.insert(*ip) {
            ips.push(*ip);
        }
    }
    ips.sort();
    ips
}

fn collect_v6_target_ips(
    rules_v6: &RwLock<HashMap<Ipv6Addr, HostLimitRule>>,
    inspected_v6_hosts: &RwLock<HashSet<Ipv6Addr>>,
) -> Vec<Ipv6Addr> {
    let mut seen = HashSet::new();
    let mut ips = Vec::new();
    for ip in rules_v6.read().keys() {
        if seen.insert(*ip) {
            ips.push(*ip);
        }
    }
    for ip in inspected_v6_hosts.read().iter() {
        if seen.insert(*ip) {
            ips.push(*ip);
        }
    }
    ips.sort();
    ips
}

fn observe_ipv4_slice(
    pkt: &[u8],
    tracker: &RwLock<FlowTracker>,
    managed_ips: &[Ipv4Addr],
    dns_engine: &parking_lot::Mutex<crate::defense::DnsAnomalyEngine>,
    dns_alerts: &parking_lot::Mutex<Vec<crate::defense::DnsAnomalyAlert>>,
    tls_reassembler: &parking_lot::Mutex<TcpHandshakeReassembler>,
    correlation: Option<&CorrelationEngine>,
) {
    if pkt.len() < 20 || ((pkt[0] >> 4) & 0x0f) != 4 {
        return;
    }
    let ihl = ((pkt[0] & 0x0f) * 4) as usize;
    if ihl < 20 || pkt.len() < ihl {
        return;
    }
    let proto = pkt[9];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let (src_port, dst_port) = if (proto == 6 || proto == 17) && pkt.len() >= ihl + 4 {
        (
            u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]),
            u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]),
        )
    } else {
        (0, 0)
    };
    let key = FlowKey {
        src_ip: IpAddr::V4(src_ip),
        dst_ip: IpAddr::V4(dst_ip),
        src_port,
        dst_port,
        proto,
    };
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let is_inbound = managed_ips.contains(&dst_ip) && !managed_ips.contains(&src_ip);
    let direction = if is_inbound {
        FlowDirection::Inbound
    } else {
        FlowDirection::Outbound
    };

    tracker
        .write()
        .record_packet(&key, pkt.len() as u64, direction, now_unix);

    let (managed_ip, managed_port, remote_ip, remote_port) = if is_inbound {
        (dst_ip, dst_port, src_ip, src_port)
    } else {
        (src_ip, src_port, dst_ip, dst_port)
    };

    let tuple = ConnectionTupleKey {
        managed_ip: IpAddr::V4(managed_ip),
        managed_port,
        remote_ip: IpAddr::V4(remote_ip),
        remote_port,
        protocol: proto,
    };

    if let Some(corr) = correlation {
        corr.record_packet_flow(tuple.clone(), pkt.len() as u64);
    }

    // Wire live DNS dissection (queries + responses) on UDP 53 packets
    if proto == 17 && (src_port == 53 || dst_port == 53) && pkt.len() >= ihl + 8 {
        let udp_payload = &pkt[ihl + 8..];
        if let Some(obs) = crate::monitor::dns_dissector::DnsDissector::parse_message(udp_payload) {
            if let Some(alert) = dns_engine.lock().evaluate_domain(&obs.qname) {
                let mut alerts = dns_alerts.lock();
                if alerts.len() >= 100 {
                    alerts.remove(0);
                }
                alerts.push(alert);
            }
            if let Some(corr) = correlation {
                let dns_host = if dst_port == 53 { src_ip } else { dst_ip };
                corr.record_dns(IpAddr::V4(dns_host), &obs, false);
            }
        }
    } else if proto == 6 && pkt.len() >= ihl + 20 {
        let tcp_offset = (((pkt[ihl + 12] >> 4) & 0x0f) * 4) as usize;
        let seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
        if tcp_offset >= 20 && pkt.len() > ihl + tcp_offset {
            let tcp_payload = &pkt[ihl + tcp_offset..];
            let flow_id = TcpFlowId {
                src_ip: IpAddr::V4(src_ip),
                src_port,
                dst_ip: IpAddr::V4(dst_ip),
                dst_port,
            };
            if let Some(meta) = tls_reassembler.lock().feed_segment_with_seq(
                flow_id,
                seq,
                tcp_payload,
                Instant::now(),
            ) {
                if let Some(corr) = correlation {
                    corr.record_tls_handshake(tuple, &meta, "tls");
                }
            }
        }
    } else if proto == 17 && (dst_port == 443 || src_port == 443) && pkt.len() >= ihl + 8 {
        let udp_payload = &pkt[ihl + 8..];
        if let Some(quic_meta) = QuicDissector::parse_packet(udp_payload) {
            if let Some(corr) = correlation {
                corr.record_quic_metadata(tuple, &quic_meta);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardingDecision {
    Forward,
    Delay(Duration),
    Drop,
}

#[derive(Debug, Clone, Copy)]
struct Ipv6HeaderWalk {
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    next_hdr: u8,
    l4_offset: usize,
    total_len: usize,
    frag_non_initial: bool,
    frag_more: bool,
}

fn is_ipv6_ext_header(next_hdr: u8) -> bool {
    matches!(next_hdr, 0 | 43 | 44 | 51 | 60)
}

fn walk_ipv6_headers(pkt: &[u8]) -> Option<Ipv6HeaderWalk> {
    if pkt.len() < 40 || ((pkt[0] >> 4) & 0x0f) != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let total_expected = 40usize.saturating_add(payload_len);
    if pkt.len() < total_expected {
        return None;
    }
    let pkt = &pkt[..total_expected];

    let mut src_octets = [0u8; 16];
    let mut dst_octets = [0u8; 16];
    src_octets.copy_from_slice(&pkt[8..24]);
    dst_octets.copy_from_slice(&pkt[24..40]);
    let src_ip = Ipv6Addr::from(src_octets);
    let dst_ip = Ipv6Addr::from(dst_octets);

    let mut next_hdr = pkt[6];
    let mut offset = 40usize;
    let mut frag_non_initial = false;
    let mut frag_more = false;

    for _ in 0..8 {
        match next_hdr {
            // Hop-by-Hop (0), Routing (43), Destination Options (60)
            0 | 43 | 60 => {
                if offset + 8 > pkt.len() {
                    return None;
                }
                let hdr_len = (pkt[offset + 1] as usize + 1) * 8;
                next_hdr = pkt[offset];
                if offset + hdr_len > pkt.len() {
                    return None;
                }
                offset += hdr_len;
            }
            // Fragment Header (44)
            44 => {
                if offset + 8 > pkt.len() {
                    return None;
                }
                let frag_field = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
                let frag_offset = frag_field >> 3;
                let more_frags = (frag_field & 0x0001) != 0;
                next_hdr = pkt[offset];
                offset += 8;
                if frag_offset != 0 {
                    frag_non_initial = true;
                }
                if more_frags {
                    frag_more = true;
                }
            }
            // Authentication Header (51)
            51 => {
                if offset + 8 > pkt.len() {
                    return None;
                }
                let hdr_len = (pkt[offset + 1] as usize + 2) * 4;
                next_hdr = pkt[offset];
                if offset + hdr_len > pkt.len() {
                    return None;
                }
                offset += hdr_len;
            }
            _ => break,
        }
    }

    // Reject excessive (>8) extension-header chains fail-closed.
    if is_ipv6_ext_header(next_hdr) {
        return None;
    }

    Some(Ipv6HeaderWalk {
        src_ip,
        dst_ip,
        next_hdr,
        l4_offset: offset,
        total_len: pkt.len(),
        frag_non_initial,
        frag_more,
    })
}

pub fn evaluate_v6_forwarding_decision(
    pkt: &[u8],
    rules_v6: &HashMap<Ipv6Addr, HostLimitRule>,
) -> ForwardingDecision {
    let Some(walk) = walk_ipv6_headers(pkt) else {
        return ForwardingDecision::Forward;
    };

    // Layer 2 + Layer 1 framing overhead: 38 bytes
    let pkt_bits = ((walk.total_len as u64) + 38) * 8;
    let is_tcp_control = if walk.next_hdr == 6
        && !walk.frag_non_initial
        && walk.total_len >= walk.l4_offset + 20
    {
        let tcp_offset = (((pkt[walk.l4_offset + 12] >> 4) & 0x0f) * 4) as usize;
        let flags = pkt[walk.l4_offset + 13];
        let has_ack = (flags & 0x10) != 0;
        let has_syn = (flags & 0x02) != 0;
        let has_fin = (flags & 0x01) != 0;
        let has_rst = (flags & 0x04) != 0;
        let is_pure_ack =
            has_ack && !has_syn && !has_fin && (walk.total_len <= (walk.l4_offset + tcp_offset));
        is_pure_ack || has_syn || has_rst
    } else {
        false
    };

    let mut pacing_delay = Duration::ZERO;
    if let Some(rule) = rules_v6.get(&walk.src_ip) {
        if rule.direction.includes_outgoing() {
            if rule.blocked {
                return ForwardingDecision::Drop;
            } else if !is_tcp_control {
                if let Some(ref bucket) = rule.ul_bucket {
                    match bucket.consume_or_wait(pkt_bits) {
                        TokenResult::Immediate => {}
                        TokenResult::Delay(d) => pacing_delay = pacing_delay.max(d),
                        TokenResult::Drop => return ForwardingDecision::Drop,
                    }
                }
            }
        }
    }

    if let Some(rule) = rules_v6.get(&walk.dst_ip) {
        if rule.direction.includes_incoming() {
            if rule.blocked {
                return ForwardingDecision::Drop;
            } else if !is_tcp_control {
                if let Some(ref bucket) = rule.dl_bucket {
                    match bucket.consume_or_wait(pkt_bits) {
                        TokenResult::Immediate => {}
                        TokenResult::Delay(d) => pacing_delay = pacing_delay.max(d),
                        TokenResult::Drop => return ForwardingDecision::Drop,
                    }
                }
            }
        }
    }

    if pacing_delay.is_zero() {
        ForwardingDecision::Forward
    } else {
        ForwardingDecision::Delay(pacing_delay)
    }
}

/// Parses an IPv6 packet slice, safely walking IPv6 extension headers and fragment markers,
/// and feeds TCP/UDP/DNS/TLS/QUIC intelligence into `CorrelationEngine`.
fn observe_ipv6_slice(
    pkt: &[u8],
    tracker: &Arc<RwLock<FlowTracker>>,
    managed_v6_ips: &[Ipv6Addr],
    dns_engine: &parking_lot::Mutex<crate::defense::DnsAnomalyEngine>,
    dns_alerts: &parking_lot::Mutex<Vec<crate::defense::DnsAnomalyAlert>>,
    tls_reassembler: &parking_lot::Mutex<TcpHandshakeReassembler>,
    correlation: Option<&CorrelationEngine>,
) -> bool {
    let Some(walk) = walk_ipv6_headers(pkt) else {
        return false;
    };
    let pkt = &pkt[..walk.total_len];
    let src_ip = walk.src_ip;
    let dst_ip = walk.dst_ip;
    let next_hdr = walk.next_hdr;
    let offset = walk.l4_offset;

    // Enforce managed-device filtering when an explicit IPv6 target list is active.
    if !managed_v6_ips.is_empty()
        && !managed_v6_ips.contains(&src_ip)
        && !managed_v6_ips.contains(&dst_ip)
    {
        return true;
    }

    let is_inbound = managed_v6_ips.contains(&dst_ip) && !managed_v6_ips.contains(&src_ip);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let v6_dir = if is_inbound {
        FlowDirection::Inbound
    } else {
        FlowDirection::Outbound
    };

    // Handle non-initial fragments and non-L4 / encrypted extension headers (No Next Header 59,
    // ESP 50, Mobility 135, HIP 139, Shim6 140) without misparsing payload as TCP/UDP.
    if walk.frag_non_initial || matches!(next_hdr, 50 | 59 | 135 | 139 | 140) {
        let (managed_ip, remote_ip) = if is_inbound {
            (dst_ip, src_ip)
        } else {
            (src_ip, dst_ip)
        };
        if let Some(corr) = correlation {
            corr.record_packet_flow(
                ConnectionTupleKey {
                    managed_ip: IpAddr::V6(managed_ip),
                    managed_port: 0,
                    remote_ip: IpAddr::V6(remote_ip),
                    remote_port: 0,
                    protocol: next_hdr,
                },
                pkt.len() as u64,
            );
        }
        let v6_key = FlowKey {
            src_ip: IpAddr::V6(src_ip),
            dst_ip: IpAddr::V6(dst_ip),
            src_port: 0,
            dst_port: 0,
            proto: next_hdr,
        };
        tracker
            .write()
            .record_packet(&v6_key, pkt.len() as u64, v6_dir, now_unix);
        return true;
    }

    // Validate TCP / UDP L4 headers fail-closed before recording flows.
    let (src_port, dst_port) = if next_hdr == 6 {
        if pkt.len() < offset + 20 {
            return false;
        }
        let tcp_offset = (((pkt[offset + 12] >> 4) & 0x0f) * 4) as usize;
        if tcp_offset < 20 || offset + tcp_offset > pkt.len() {
            return false;
        }
        (
            u16::from_be_bytes([pkt[offset], pkt[offset + 1]]),
            u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]),
        )
    } else if next_hdr == 17 {
        if pkt.len() < offset + 8 {
            return false;
        }
        let udp_len = u16::from_be_bytes([pkt[offset + 4], pkt[offset + 5]]) as usize;
        if udp_len < 8 || offset + udp_len > pkt.len() {
            return false;
        }
        (
            u16::from_be_bytes([pkt[offset], pkt[offset + 1]]),
            u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]),
        )
    } else {
        (0, 0)
    };

    let (managed_ip, managed_port, remote_ip, remote_port) = if is_inbound {
        (dst_ip, dst_port, src_ip, src_port)
    } else {
        (src_ip, src_port, dst_ip, dst_port)
    };

    let tuple = ConnectionTupleKey {
        managed_ip: IpAddr::V6(managed_ip),
        managed_port,
        remote_ip: IpAddr::V6(remote_ip),
        remote_port,
        protocol: next_hdr,
    };

    if let Some(corr) = correlation {
        corr.record_packet_flow(tuple.clone(), pkt.len() as u64);
    }
    let v6_key = FlowKey {
        src_ip: IpAddr::V6(src_ip),
        dst_ip: IpAddr::V6(dst_ip),
        src_port,
        dst_port,
        proto: next_hdr,
    };
    tracker
        .write()
        .record_packet(&v6_key, pkt.len() as u64, v6_dir, now_unix);

    // Only dissect L4 application handshakes on unfragmented packets.
    if !walk.frag_more {
        if next_hdr == 17 && (src_port == 53 || dst_port == 53) {
            let udp_payload = &pkt[offset + 8..];
            if let Some(obs) =
                crate::monitor::dns_dissector::DnsDissector::parse_message(udp_payload)
            {
                if let Some(alert) = dns_engine.lock().evaluate_domain(&obs.qname) {
                    let mut alerts = dns_alerts.lock();
                    if alerts.len() >= 100 {
                        alerts.remove(0);
                    }
                    alerts.push(alert);
                }
                if let Some(corr) = correlation {
                    let dns_host = if dst_port == 53 { src_ip } else { dst_ip };
                    corr.record_dns(IpAddr::V6(dns_host), &obs, false);
                }
            }
        } else if next_hdr == 6 {
            let tcp_offset = (((pkt[offset + 12] >> 4) & 0x0f) * 4) as usize;
            let seq = u32::from_be_bytes([
                pkt[offset + 4],
                pkt[offset + 5],
                pkt[offset + 6],
                pkt[offset + 7],
            ]);
            if pkt.len() > offset + tcp_offset {
                let tcp_payload = &pkt[offset + tcp_offset..];
                let flow_id = TcpFlowId {
                    src_ip: IpAddr::V6(src_ip),
                    src_port,
                    dst_ip: IpAddr::V6(dst_ip),
                    dst_port,
                };
                if let Some(meta) = tls_reassembler.lock().feed_segment_with_seq(
                    flow_id,
                    seq,
                    tcp_payload,
                    Instant::now(),
                ) {
                    if let Some(corr) = correlation {
                        corr.record_tls_handshake(tuple, &meta, "tls");
                    }
                }
            }
        } else if next_hdr == 17 && (dst_port == 443 || src_port == 443) {
            let udp_payload = &pkt[offset + 8..];
            if let Some(quic_meta) = QuicDissector::parse_packet(udp_payload) {
                if let Some(corr) = correlation {
                    corr.record_quic_metadata(tuple, &quic_meta);
                }
            }
        }
    }

    true
}

impl Drop for TrafficLimiter {
    fn drop(&mut self) {
        // Only run destructive teardown when the last clone drops
        if Arc::strong_count(&self.owner_token) <= 1 {
            self.stop();
        }
    }
}

struct DelayedPacket {
    data: Vec<u8>,
    addr: [u8; 128],
    send_at: Instant,
    seq: u64,
}

impl PartialEq for DelayedPacket {
    fn eq(&self, other: &Self) -> bool {
        self.send_at == other.send_at && self.seq == other.seq
    }
}

impl Eq for DelayedPacket {}

impl PartialOrd for DelayedPacket {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DelayedPacket {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.send_at
            .cmp(&other.send_at)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

#[allow(clippy::too_many_arguments)]
fn run_windivert_loop(
    rules: Arc<RwLock<HashMap<Ipv4Addr, HostLimitRule>>>,
    rules_v6: Arc<RwLock<HashMap<Ipv6Addr, HostLimitRule>>>,
    fault_profiles: Arc<RwLock<HashMap<Ipv4Addr, FaultProfile>>>,
    inspected_hosts: Arc<RwLock<HashSet<Ipv4Addr>>>,
    inspected_v6_hosts: Arc<RwLock<HashSet<Ipv6Addr>>>,
    has_faults: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    filter_reload: Arc<AtomicBool>,
    active_handle: Arc<
        parking_lot::Mutex<Option<(WinDivertHandle, WinDivertCloseFn, WinDivertShutdownFn)>>,
    >,
    meter: Arc<crate::monitor::BandwidthMeter>,
    inspection_pipeline: Arc<InspectionPipeline>,
) {
    use std::ffi::CString;

    type WinDivertOpenFn = unsafe extern "system" fn(
        filter: *const i8,
        layer: u32,
        priority: i16,
        flags: u64,
    ) -> *mut std::ffi::c_void;

    type WinDivertRecvFn = unsafe extern "system" fn(
        handle: *mut std::ffi::c_void,
        p_packet: *mut u8,
        packet_len: u32,
        p_read_len: *mut u32,
        p_addr: *mut u8,
    ) -> i32;

    type WinDivertSendFn = unsafe extern "system" fn(
        handle: *mut std::ffi::c_void,
        p_packet: *const u8,
        packet_len: u32,
        p_send_len: *mut u32,
        p_addr: *const u8,
    ) -> i32;

    // Dynamically load WinDivert.dll or WinDivert64.dll safely from exe dir or System32 (never CWD)
    let mut h_module = crate::platform::load_safe_system_or_app_dll("WinDivert64.dll");
    if h_module.is_null() {
        h_module = crate::platform::load_safe_system_or_app_dll("WinDivert.dll");
    }

    if h_module.is_null() {
        eprintln!("\n[ERR] WinDivert.dll / WinDivert64.dll not found in trusted application path.");
        eprintln!(
            "[ERR] Ensure WinDivert64.dll and WinDivert64.sys are placed alongside rustrict.exe.\n"
        );
        running.store(false, Ordering::SeqCst);
        return;
    }

    let open_fn: WinDivertOpenFn = unsafe {
        let name = CString::new("WinDivertOpen").unwrap();
        let addr = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            h_module,
            name.as_ptr() as *const u8,
        );
        if addr.is_none() {
            eprintln!("[ERR] Symbol WinDivertOpen not found in WinDivert.dll");
            running.store(false, Ordering::SeqCst);
            crate::platform::free_library(h_module);
            return;
        }
        std::mem::transmute(addr)
    };

    let recv_fn: WinDivertRecvFn = unsafe {
        let name = CString::new("WinDivertRecv").unwrap();
        let addr = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            h_module,
            name.as_ptr() as *const u8,
        );
        if addr.is_none() {
            running.store(false, Ordering::SeqCst);
            crate::platform::free_library(h_module);
            return;
        }
        std::mem::transmute(addr)
    };

    let send_fn: WinDivertSendFn = unsafe {
        let name = CString::new("WinDivertSend").unwrap();
        let addr = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            h_module,
            name.as_ptr() as *const u8,
        );
        if addr.is_none() {
            running.store(false, Ordering::SeqCst);
            crate::platform::free_library(h_module);
            return;
        }
        std::mem::transmute(addr)
    };

    let close_fn: WinDivertCloseFn = unsafe {
        let name = CString::new("WinDivertClose").unwrap();
        let addr = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            h_module,
            name.as_ptr() as *const u8,
        );
        if addr.is_none() {
            running.store(false, Ordering::SeqCst);
            crate::platform::free_library(h_module);
            return;
        }
        std::mem::transmute(addr)
    };

    let shutdown_fn: WinDivertShutdownFn = unsafe {
        let name = CString::new("WinDivertShutdown").unwrap();
        let addr = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            h_module,
            name.as_ptr() as *const u8,
        );
        if addr.is_none() {
            running.store(false, Ordering::SeqCst);
            crate::platform::free_library(h_module);
            return;
        }
        std::mem::transmute(addr)
    };

    // Spawn non-blocking background worker for delayed packets so the main receive loop is never stalled.
    // Bounded channel (4096 slots, roughly 3-6 MB of queued frames at MTU) absorbs a burst of
    // paced packets without unbounded memory growth. It is deliberately shallow: a deeper queue
    // would add seconds of latency to already-paced traffic, and the token bucket caps any single
    // wait at 5 s, so the queue only has to cover bursts, not sustained overload. Packets that
    // arrive when the queue is full are dropped and counted in QUEUE_DROP_COUNT.
    let (delay_tx, delay_rx) = std::sync::mpsc::sync_channel::<DelayedPacket>(4096);
    let delay_running = Arc::clone(&running);
    let delay_active_handle = Arc::clone(&active_handle);
    let delay_worker = thread::spawn(move || {
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;

        // Request 1 ms Windows timer resolution for accurate packet pacing instead of 15.6 ms default.
        let winmm_mod = crate::platform::load_safe_system_or_app_dll("winmm.dll");
        let time_end_fn: Option<unsafe extern "system" fn(u32) -> u32> = if !winmm_mod.is_null() {
            let begin_name = CString::new("timeBeginPeriod").unwrap();
            let end_name = CString::new("timeEndPeriod").unwrap();
            let begin_addr = unsafe {
                windows_sys::Win32::System::LibraryLoader::GetProcAddress(
                    winmm_mod,
                    begin_name.as_ptr() as *const u8,
                )
            };
            let end_addr = unsafe {
                windows_sys::Win32::System::LibraryLoader::GetProcAddress(
                    winmm_mod,
                    end_name.as_ptr() as *const u8,
                )
            };
            if let Some(begin_ptr) = begin_addr {
                let begin_fn: unsafe extern "system" fn(u32) -> u32 =
                    unsafe { std::mem::transmute(begin_ptr) };
                unsafe {
                    begin_fn(1);
                }
            }
            end_addr.map(|p| unsafe { std::mem::transmute(p) })
        } else {
            None
        };

        let mut heap: BinaryHeap<Reverse<DelayedPacket>> = BinaryHeap::new();

        while delay_running.load(Ordering::Relaxed) {
            // Drain any newly queued packets without blocking so earliest deadlines always win.
            while let Ok(pkt) = delay_rx.try_recv() {
                heap.push(Reverse(pkt));
            }

            if let Some(Reverse(ref earliest)) = heap.peek() {
                let now = Instant::now();
                if earliest.send_at <= now {
                    let Reverse(pkt) = heap.pop().unwrap();
                    let mut sent = false;
                    // If a filter reload is briefly swapping active_handle, wait briefly instead of dropping.
                    for _ in 0..25 {
                        if !delay_running.load(Ordering::Relaxed) {
                            break;
                        }
                        if let Some((h, _, _)) = delay_active_handle.lock().as_ref() {
                            unsafe {
                                send_packet_checked(
                                    send_fn,
                                    h.0,
                                    pkt.data.as_ptr(),
                                    pkt.data.len() as u32,
                                    pkt.addr.as_ptr(),
                                    true,
                                );
                            }
                            sent = true;
                            break;
                        }
                        thread::sleep(Duration::from_millis(1));
                    }
                    if !sent {
                        DELAYED_SEND_ERROR_COUNT.fetch_add(1, Ordering::Relaxed);
                        SEND_ERROR_COUNT.fetch_add(1, Ordering::Relaxed);
                    }
                    continue;
                }

                let wait = earliest.send_at - now;
                if wait <= Duration::from_millis(1) {
                    while Instant::now() < earliest.send_at && delay_running.load(Ordering::Relaxed)
                    {
                        std::hint::spin_loop();
                    }
                } else {
                    match delay_rx.recv_timeout(wait.min(Duration::from_millis(10))) {
                        Ok(pkt) => heap.push(Reverse(pkt)),
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    }
                }
            } else {
                match delay_rx.recv_timeout(Duration::from_millis(20)) {
                    Ok(pkt) => heap.push(Reverse(pkt)),
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
        }

        if let Some(end_fn) = time_end_fn {
            unsafe {
                end_fn(1);
            }
        }
        if !winmm_mod.is_null() {
            unsafe {
                crate::platform::free_library(winmm_mod);
            }
        }
    });

    let mut packet_buf = vec![0u8; 65535];
    let mut addr_buf = [0u8; 128]; // WinDivertAddress structure
    let mut read_len: u32 = 0;
    let mut delay_seq: u64 = 0;

    while running.load(Ordering::Relaxed) {
        // Clear reload flag BEFORE reading target rules and opening the handle so a
        // concurrent reload_filter() during WinDivertOpen is never lost.
        filter_reload.store(false, Ordering::SeqCst);

        // Open WinDivert on forward layer: layer 1 = NETWORK_FORWARD
        // Build scoped target filter to prevent capturing unrelated Hyper-V, VPN, or ICS traffic
        let target_ips = collect_target_ips(&rules, &fault_profiles, &inspected_hosts);
        let target_v6 = collect_v6_target_ips(&rules_v6, &inspected_v6_hosts);
        let filter_str = build_target_filter_dual(&target_ips, &target_v6);
        *LAST_OPENED_FILTER.lock() = Some(filter_str.clone());
        let filter = match CString::new(filter_str.as_str()) {
            Ok(f) => f,
            Err(_) => {
                // Never fall back to a match-all filter: a filter we cannot
                // express must fail closed.
                eprintln!(
                    "[ERR] WinDivert filter contains an interior NUL byte; refusing to open a match-all filter."
                );
                running.store(false, Ordering::SeqCst);
                break;
            }
        };
        let handle = unsafe { open_fn(filter.as_ptr(), 1, 0, 0) };
        if handle.is_null() || handle == -1isize as *mut std::ffi::c_void {
            let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            eprintln!("\n[ERR] WinDivertOpen failed (Error Code: {}).", err);
            if err == 5 {
                eprintln!(
                    "[ERR] Administrator permissions required to start the WinDivert driver.\n"
                );
            } else if err == 2 {
                eprintln!(
                    "[ERR] WinDivert64.sys driver file missing from application directory.\n"
                );
            }
            running.store(false, Ordering::SeqCst);
            break;
        }

        *active_handle.lock() = Some((WinDivertHandle(handle), close_fn, shutdown_fn));

        while running.load(Ordering::Relaxed) && !filter_reload.load(Ordering::Relaxed) {
            let res = unsafe {
                recv_fn(
                    handle,
                    packet_buf.as_mut_ptr(),
                    packet_buf.len() as u32,
                    &mut read_len as *mut u32,
                    addr_buf.as_mut_ptr(),
                )
            };

            if res == 0 {
                if !running.load(Ordering::Relaxed) || filter_reload.load(Ordering::Relaxed) {
                    break;
                }
                let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
                if err == 995 || err == 6 {
                    // ERROR_OPERATION_ABORTED (995) or ERROR_INVALID_HANDLE (6)
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }

            if read_len < 20 {
                // Forward short packets unchanged so small frames (<20 bytes) are not lost
                unsafe {
                    send_packet_checked(
                        send_fn,
                        handle,
                        packet_buf.as_ptr(),
                        read_len,
                        addr_buf.as_ptr(),
                        false,
                    );
                }
                continue;
            }

            // Parse IPv4 header
            let version = (packet_buf[0] >> 4) & 0x0f;
            if version != 4 {
                if version == 6 {
                    // Enqueue IPv6 packet for asynchronous inspection without blocking forwarding.
                    let pkt_slice = &packet_buf[..read_len as usize];
                    let _ = inspection_pipeline.try_enqueue(pkt_slice);
                    let decision = {
                        let map_v6 = rules_v6.read();
                        evaluate_v6_forwarding_decision(pkt_slice, &map_v6)
                    };
                    match decision {
                        ForwardingDecision::Drop => {
                            POLICY_DROP_COUNT.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        ForwardingDecision::Delay(delay) => {
                            delay_seq = delay_seq.wrapping_add(1);
                            if delay_tx
                                .try_send(DelayedPacket {
                                    data: pkt_slice.to_vec(),
                                    addr: addr_buf,
                                    send_at: Instant::now() + delay,
                                    seq: delay_seq,
                                })
                                .is_err()
                            {
                                QUEUE_DROP_COUNT.fetch_add(1, Ordering::Relaxed);
                            }
                            continue;
                        }
                        ForwardingDecision::Forward => {}
                    }
                }
                unsafe {
                    send_packet_checked(
                        send_fn,
                        handle,
                        packet_buf.as_ptr(),
                        read_len,
                        addr_buf.as_ptr(),
                        false,
                    );
                }
                continue;
            }

            // Non-blocking handoff to bounded inspection worker; forwarding never stalls on dissection.
            let _ = inspection_pipeline.try_enqueue(&packet_buf[..read_len as usize]);

            let src_ip = Ipv4Addr::new(
                packet_buf[12],
                packet_buf[13],
                packet_buf[14],
                packet_buf[15],
            );
            let dst_ip = Ipv4Addr::new(
                packet_buf[16],
                packet_buf[17],
                packet_buf[18],
                packet_buf[19],
            );
            meter.record_packet(src_ip, dst_ip, read_len as u64);
            // Layer 2 + Layer 1 framing overhead: 14 (Ethernet MAC header) + 4 (FCS) + 8 (preamble/SFD) + 12 (IFG) = 38 bytes
            let pkt_bits = ((read_len as u64) + 38) * 8;
            let ihl = ((packet_buf[0] & 0x0f) * 4) as usize;
            let protocol = packet_buf[9];

            // Detect pure TCP ACKs (zero payload) or TCP control packets (SYN/FIN/RST)
            // to preserve connection handshakes and reverse ACK clocks without rate penalty
            let is_tcp_control = if protocol == 6 && (read_len as usize) >= (ihl + 20) {
                let tcp_offset = (((packet_buf[ihl + 12] >> 4) & 0x0f) * 4) as usize;
                let flags = packet_buf[ihl + 13];
                let has_ack = (flags & 0x10) != 0;
                let has_syn = (flags & 0x02) != 0;
                let has_fin = (flags & 0x01) != 0;
                let has_rst = (flags & 0x04) != 0;
                let total_ip_len = u16::from_be_bytes([packet_buf[2], packet_buf[3]]) as usize;
                let is_pure_ack =
                    has_ack && !has_syn && !has_fin && (total_ip_len <= (ihl + tcp_offset));
                is_pure_ack || has_syn || has_rst
            } else {
                false
            };

            let mut pacing_delay = Duration::ZERO;
            let mut drop_packet = false;

            // Zero-allocation rule inspection: inspect rule by reference while holding short read lock
            {
                let rule_map = rules.read();
                if let Some(rule) = rule_map.get(&src_ip) {
                    if rule.direction.includes_outgoing() {
                        if rule.blocked {
                            drop_packet = true;
                        } else if !is_tcp_control {
                            if let Some(ref bucket) = rule.ul_bucket {
                                match bucket.consume_or_wait(pkt_bits) {
                                    TokenResult::Immediate => {}
                                    TokenResult::Delay(d) => pacing_delay = pacing_delay.max(d),
                                    TokenResult::Drop => drop_packet = true,
                                }
                            }
                        }
                    }
                }

                if !drop_packet {
                    if let Some(rule) = rule_map.get(&dst_ip) {
                        if rule.direction.includes_incoming() {
                            if rule.blocked {
                                drop_packet = true;
                            } else if !is_tcp_control {
                                if let Some(ref bucket) = rule.dl_bucket {
                                    match bucket.consume_or_wait(pkt_bits) {
                                        TokenResult::Immediate => {}
                                        TokenResult::Delay(d) => pacing_delay = pacing_delay.max(d),
                                        TokenResult::Drop => drop_packet = true,
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if drop_packet {
                POLICY_DROP_COUNT.fetch_add(1, Ordering::Relaxed);
                continue; // Drop packet immediately
            }

            // Check Resilience / Fault Injection Profiles only if faults are actively configured
            let fault_delay = if has_faults.load(Ordering::Relaxed) {
                let fault_map = fault_profiles.read();
                let src_fault = fault_map.get(&src_ip);
                let dst_fault = fault_map.get(&dst_ip);

                if let Some(fault) = src_fault {
                    if fault.should_drop() {
                        POLICY_DROP_COUNT.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }
                if let Some(fault) = dst_fault {
                    if fault.should_drop() {
                        POLICY_DROP_COUNT.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }

                match (src_fault, dst_fault) {
                    (Some(f1), Some(f2)) => f1.compute_delay().max(f2.compute_delay()),
                    (Some(f), None) | (None, Some(f)) => f.compute_delay(),
                    (None, None) => Duration::ZERO,
                }
            } else {
                Duration::ZERO
            };

            let total_delay = pacing_delay.max(fault_delay);

            if !total_delay.is_zero() {
                // Offload delayed/paced packet to background queue without blocking the forward loop.
                // If the pacing queue is full (4096 slots), track drop metric to surface buffer pressure.
                delay_seq = delay_seq.wrapping_add(1);
                if delay_tx
                    .try_send(DelayedPacket {
                        data: packet_buf[..read_len as usize].to_vec(),
                        addr: addr_buf,
                        send_at: Instant::now() + total_delay,
                        seq: delay_seq,
                    })
                    .is_err()
                {
                    QUEUE_DROP_COUNT.fetch_add(1, Ordering::Relaxed);
                }
                continue;
            }

            // Forward allowed packet immediately
            unsafe {
                send_packet_checked(
                    send_fn,
                    handle,
                    packet_buf.as_ptr(),
                    read_len,
                    addr_buf.as_ptr(),
                    false,
                );
            }
        }

        // The worker owns the handle and closes it only after recv has returned,
        // so reload/stop can never free it underneath a blocked recv.
        {
            // Only clear the slot when it still holds *this* worker's handle: after a
            // stop()/start_worker() cycle a newer worker may already have published its own
            // handle, and clearing unconditionally would orphan that filter forever.
            let mut slot = active_handle.lock();
            let is_ours = slot
                .as_ref()
                .map(|(h, _, _)| h.0 == handle)
                .unwrap_or(false);
            if is_ours {
                *slot = None;
            }
        }
        unsafe {
            close_fn(handle);
        }

        // Reopen only for an explicit filter reload requested while we were running. Do not
        // re-test the shared `running` flag here: a restarted worker could have set it back to
        // true and this (stopping) thread would resurrect itself and open a second filter.
        let reopen = running.load(Ordering::SeqCst) && filter_reload.load(Ordering::SeqCst);
        if !reopen {
            break;
        }
    }

    let _ = delay_worker.join();
    unsafe {
        crate::platform::free_library(h_module);
    }
}

use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::Ipv4Addr;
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
use crate::monitor::{FlowDirection, FlowKey, FlowStats, FlowTracker};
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

#[derive(Clone, Copy)]
pub struct WinDivertHandle(pub *mut std::ffi::c_void);
unsafe impl Send for WinDivertHandle {}
unsafe impl Sync for WinDivertHandle {}

pub static QUEUE_DROP_COUNT: AtomicU64 = AtomicU64::new(0);
pub static LAST_OPENED_FILTER: parking_lot::Mutex<Option<String>> = parking_lot::Mutex::new(None);

pub fn queue_drop_count() -> u64 {
    QUEUE_DROP_COUNT.load(Ordering::SeqCst)
}

pub fn last_opened_filter() -> Option<String> {
    LAST_OPENED_FILTER.lock().clone()
}

/// Constructs a targeted WinDivert filter expression matching only managed targets.
/// Prevents global system-wide diversion of unrelated Hyper-V, VPN, or ICS traffic.
pub fn build_target_filter(ips: &[Ipv4Addr]) -> String {
    if ips.is_empty() {
        "false".to_string()
    } else {
        let clauses: Vec<String> = ips
            .iter()
            .map(|ip| format!("(ip.SrcAddr == {} or ip.DstAddr == {})", ip, ip))
            .collect();
        clauses.join(" or ")
    }
}

#[derive(Clone)]
pub struct TrafficLimiter {
    rules: Arc<RwLock<HashMap<Ipv4Addr, HostLimitRule>>>,
    fault_profiles: Arc<RwLock<HashMap<Ipv4Addr, FaultProfile>>>,
    has_faults: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    dry_run: Arc<AtomicBool>,
    filter_reload: Arc<AtomicBool>,
    active_handle: Arc<parking_lot::Mutex<Option<(WinDivertHandle, WinDivertCloseFn)>>>,
    flow_tracker: Arc<RwLock<FlowTracker>>,
    meter: Arc<crate::monitor::BandwidthMeter>,
    dns_engine: Arc<parking_lot::Mutex<crate::defense::DnsAnomalyEngine>>,
    dns_alerts: Arc<parking_lot::Mutex<Vec<crate::defense::DnsAnomalyAlert>>>,
    owner_token: Arc<()>,
}

impl Default for TrafficLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficLimiter {
    pub fn new() -> Self {
        Self {
            rules: Arc::new(RwLock::new(HashMap::new())),
            fault_profiles: Arc::new(RwLock::new(HashMap::new())),
            has_faults: Arc::new(AtomicBool::new(false)),
            running: Arc::new(AtomicBool::new(false)),
            dry_run: Arc::new(AtomicBool::new(false)),
            filter_reload: Arc::new(AtomicBool::new(false)),
            active_handle: Arc::new(parking_lot::Mutex::new(None)),
            flow_tracker: Arc::new(RwLock::new(FlowTracker::new(120))),
            meter: Arc::new(crate::monitor::BandwidthMeter::new()),
            dns_engine: Arc::new(parking_lot::Mutex::new(
                crate::defense::DnsAnomalyEngine::new(4.0, 50),
            )),
            dns_alerts: Arc::new(parking_lot::Mutex::new(Vec::new())),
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
        if self.running.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err("WinDivert kernel filter initialization timed out".into())
        }
    }

    pub fn reload_filter(&self) {
        if self.running.load(Ordering::SeqCst) {
            self.filter_reload.store(true, Ordering::SeqCst);
            if let Some((h, close_fn)) = self.active_handle.lock().take() {
                unsafe {
                    close_fn(h.0);
                }
            }
        } else if self.dry_run.load(Ordering::Relaxed) {
            let mut ips: Vec<Ipv4Addr> = self.rules.read().keys().copied().collect();
            for ip in self.fault_profiles.read().keys() {
                if !ips.contains(ip) {
                    ips.push(*ip);
                }
            }
            *LAST_OPENED_FILTER.lock() = Some(build_target_filter(&ips));
        }
    }

    pub fn dns_alerts(&self) -> Vec<crate::defense::DnsAnomalyAlert> {
        self.dns_alerts.lock().clone()
    }

    /// Accessor for the active bandwidth rate & volume meter.
    pub fn meter(&self) -> &Arc<crate::monitor::BandwidthMeter> {
        &self.meter
    }

    /// Observes a raw IPv4 packet slice and updates the 5-tuple stateful flow table.
    pub fn observe_packet(&self, pkt: &[u8]) {
        let managed_ips: Vec<Ipv4Addr> = self.rules.read().keys().copied().collect();
        observe_ipv4_slice(
            pkt,
            &self.flow_tracker,
            &managed_ips,
            &self.dns_engine,
            &self.dns_alerts,
        );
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

        self.rules.write().insert(ip, rule);
        LIMITER_ACTIVATION_COUNT.fetch_add(1, Ordering::SeqCst);

        if let Err(e) = self.ensure_started() {
            self.rules.write().remove(&ip);
            return Err(e);
        }
        self.reload_filter();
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

        self.rules.write().insert(ip, rule);
        LIMITER_ACTIVATION_COUNT.fetch_add(1, Ordering::SeqCst);

        if let Err(e) = self.ensure_started() {
            self.rules.write().remove(&ip);
            return Err(e);
        }
        self.reload_filter();
        Ok(())
    }

    pub fn unlimit(&self, ip: &Ipv4Addr) {
        self.rules.write().remove(ip);
        let mut fp = self.fault_profiles.write();
        fp.remove(ip);
        self.has_faults.store(!fp.is_empty(), Ordering::Relaxed);
        drop(fp);
        if self.rules.read().is_empty() && self.fault_profiles.read().is_empty() {
            self.stop();
        } else {
            self.reload_filter();
        }
    }

    pub fn set_fault(&self, ip: Ipv4Addr, profile: FaultProfile) -> Result<(), String> {
        self.fault_profiles.write().insert(ip, profile);
        self.has_faults.store(true, Ordering::Relaxed);
        LIMITER_ACTIVATION_COUNT.fetch_add(1, Ordering::SeqCst);
        if let Err(e) = self.ensure_started() {
            self.fault_profiles.write().remove(&ip);
            self.has_faults
                .store(!self.fault_profiles.read().is_empty(), Ordering::Relaxed);
            return Err(e);
        }
        self.reload_filter();
        Ok(())
    }

    pub fn clear_fault(&self, ip: &Ipv4Addr) {
        let mut fp = self.fault_profiles.write();
        fp.remove(ip);
        self.has_faults.store(!fp.is_empty(), Ordering::Relaxed);
        drop(fp);
        if self.rules.read().is_empty() && self.fault_profiles.read().is_empty() {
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
        if let Some((h, close_fn)) = self.active_handle.lock().take() {
            unsafe {
                close_fn(h.0);
            }
        }
        *LAST_OPENED_FILTER.lock() = Some("false".to_string());
    }

    fn start_worker(&self) {
        if self.running.swap(true, Ordering::SeqCst) {
            return; // Already running
        }

        let rules = Arc::clone(&self.rules);
        let fault_profiles = Arc::clone(&self.fault_profiles);
        let has_faults = Arc::clone(&self.has_faults);
        let running = Arc::clone(&self.running);
        let filter_reload = Arc::clone(&self.filter_reload);
        let active_handle = Arc::clone(&self.active_handle);
        let flow_tracker = Arc::clone(&self.flow_tracker);
        let meter = Arc::clone(&self.meter);
        let dns_engine = Arc::clone(&self.dns_engine);
        let dns_alerts = Arc::clone(&self.dns_alerts);

        thread::spawn(move || {
            run_windivert_loop(
                rules,
                fault_profiles,
                has_faults,
                running,
                filter_reload,
                active_handle,
                flow_tracker,
                meter,
                dns_engine,
                dns_alerts,
            );
        });
    }
}

fn observe_ipv4_slice(
    pkt: &[u8],
    tracker: &RwLock<FlowTracker>,
    managed_ips: &[Ipv4Addr],
    dns_engine: &parking_lot::Mutex<crate::defense::DnsAnomalyEngine>,
    dns_alerts: &parking_lot::Mutex<Vec<crate::defense::DnsAnomalyAlert>>,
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
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        proto,
    };
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // Derive genuine flow direction:
    // If destination is a managed target and source is external, this is Inbound (Rx for target).
    let direction = if managed_ips.contains(&dst_ip) && !managed_ips.contains(&src_ip) {
        FlowDirection::Inbound
    } else {
        FlowDirection::Outbound
    };

    tracker
        .write()
        .record_packet(&key, pkt.len() as u64, direction, now_unix);

    // Wire live DNS dissection on UDP 53 packets
    if proto == 17 && (src_port == 53 || dst_port == 53) && pkt.len() >= ihl + 8 {
        let udp_payload = &pkt[ihl + 8..];
        if let Some(query) = crate::monitor::dns_dissector::DnsDissector::parse_query(udp_payload) {
            if let Some(alert) = dns_engine.lock().evaluate_domain(&query.qname) {
                let mut alerts = dns_alerts.lock();
                if alerts.len() >= 100 {
                    alerts.remove(0);
                }
                alerts.push(alert);
            }
        }
    }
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
}

#[allow(clippy::too_many_arguments)]
fn run_windivert_loop(
    rules: Arc<RwLock<HashMap<Ipv4Addr, HostLimitRule>>>,
    fault_profiles: Arc<RwLock<HashMap<Ipv4Addr, FaultProfile>>>,
    has_faults: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    filter_reload: Arc<AtomicBool>,
    active_handle: Arc<parking_lot::Mutex<Option<(WinDivertHandle, WinDivertCloseFn)>>>,
    flow_tracker: Arc<RwLock<FlowTracker>>,
    meter: Arc<crate::monitor::BandwidthMeter>,
    dns_engine: Arc<parking_lot::Mutex<crate::defense::DnsAnomalyEngine>>,
    dns_alerts: Arc<parking_lot::Mutex<Vec<crate::defense::DnsAnomalyAlert>>>,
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

    // Spawn non-blocking background worker for delayed packets so the main receive loop is never stalled.
    // Bounded channel (4096 slots) prevents unbounded memory growth while supporting low-rate queues.
    let (delay_tx, delay_rx) = std::sync::mpsc::sync_channel::<DelayedPacket>(4096);
    let delay_running = Arc::clone(&running);
    let delay_active_handle = Arc::clone(&active_handle);
    let delay_worker = thread::spawn(move || {
        while delay_running.load(Ordering::Relaxed) {
            if let Ok(pkt) = delay_rx.recv_timeout(Duration::from_millis(20)) {
                let mut now = Instant::now();
                while pkt.send_at > now && delay_running.load(Ordering::Relaxed) {
                    let sleep_dur = (pkt.send_at - now).min(Duration::from_millis(10));
                    thread::sleep(sleep_dur);
                    now = Instant::now();
                }
                if delay_running.load(Ordering::Relaxed) && now >= pkt.send_at {
                    if let Some((h, _)) = delay_active_handle.lock().as_ref() {
                        let _ = unsafe {
                            send_fn(
                                h.0,
                                pkt.data.as_ptr(),
                                pkt.data.len() as u32,
                                std::ptr::null_mut(),
                                pkt.addr.as_ptr(),
                            )
                        };
                    }
                }
            }
        }
    });

    let mut packet_buf = vec![0u8; 65535];
    let mut addr_buf = [0u8; 128]; // WinDivertAddress structure
    let mut read_len: u32 = 0;

    while running.load(Ordering::Relaxed) {
        // Open WinDivert on forward layer: layer 1 = NETWORK_FORWARD
        // Build scoped target filter to prevent capturing unrelated Hyper-V, VPN, or ICS traffic
        let mut target_ips: Vec<Ipv4Addr> = rules.read().keys().copied().collect();
        for ip in fault_profiles.read().keys() {
            if !target_ips.contains(ip) {
                target_ips.push(*ip);
            }
        }
        let filter_str = build_target_filter(&target_ips);
        *LAST_OPENED_FILTER.lock() = Some(filter_str.clone());
        let filter =
            CString::new(filter_str.as_str()).unwrap_or_else(|_| CString::new("true").unwrap());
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

        *active_handle.lock() = Some((WinDivertHandle(handle), close_fn));
        filter_reload.store(false, Ordering::SeqCst);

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
                let _ = unsafe {
                    send_fn(
                        handle,
                        packet_buf.as_ptr(),
                        read_len,
                        std::ptr::null_mut(),
                        addr_buf.as_ptr(),
                    )
                };
                continue;
            }

            // Parse IPv4 header
            let version = (packet_buf[0] >> 4) & 0x0f;
            if version != 4 {
                // Forward non-IPv4 (such as IPv6) unchanged so host IPv6 connectivity is preserved.
                // (Target-specific IPv6 bandwidth shaping is currently not implemented).
                let _ = unsafe {
                    send_fn(
                        handle,
                        packet_buf.as_ptr(),
                        read_len,
                        std::ptr::null_mut(),
                        addr_buf.as_ptr(),
                    )
                };
                continue;
            }

            let managed_ips: Vec<Ipv4Addr> = rules.read().keys().copied().collect();
            observe_ipv4_slice(
                &packet_buf[..read_len as usize],
                &flow_tracker,
                &managed_ips,
                &dns_engine,
                &dns_alerts,
            );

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
                continue; // Drop packet immediately
            }

            // Check Resilience / Fault Injection Profiles only if faults are actively configured
            let fault_delay = if has_faults.load(Ordering::Relaxed) {
                let fault_map = fault_profiles.read();
                let src_fault = fault_map.get(&src_ip);
                let dst_fault = fault_map.get(&dst_ip);

                if let Some(fault) = src_fault {
                    if fault.should_drop() {
                        continue;
                    }
                }
                if let Some(fault) = dst_fault {
                    if fault.should_drop() {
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
                if delay_tx
                    .try_send(DelayedPacket {
                        data: packet_buf[..read_len as usize].to_vec(),
                        addr: addr_buf,
                        send_at: Instant::now() + total_delay,
                    })
                    .is_err()
                {
                    QUEUE_DROP_COUNT.fetch_add(1, Ordering::Relaxed);
                }
                continue;
            }

            // Forward allowed packet immediately
            let _ = unsafe {
                send_fn(
                    handle,
                    packet_buf.as_ptr(),
                    read_len,
                    std::ptr::null_mut(),
                    addr_buf.as_ptr(),
                )
            };
        }

        if let Some((h, close)) = active_handle.lock().take() {
            unsafe {
                close(h.0);
            }
        }
    }

    let _ = delay_worker.join();
    unsafe {
        crate::platform::free_library(h_module);
    }
}

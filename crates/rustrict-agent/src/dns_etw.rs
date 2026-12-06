use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsEtwObservation {
    pub qname: String,
    pub query_type: u16,
    pub source: String,
    pub process_id: Option<u32>,
    pub process_name: Option<String>,
    /// True only when explicit encrypted-DNS transport evidence (e.g. DoH `https://` or DoT `:853`) is observed.
    pub encrypted_dns_hint: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsEtwStatus {
    Unavailable,
    RequiresElevation,
    SessionStarted,
    ProviderEnabled,
    ActivelyReceivingEvents,
    Stopped,
    Failed,
}

impl DnsEtwStatus {
    pub fn is_healthy(self) -> bool {
        matches!(self, Self::ProviderEnabled | Self::ActivelyReceivingEvents)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsEtwMetrics {
    pub received_events: u64,
    pub dropped_events: u64,
    pub decode_errors: u64,
}

/// Manages an isolated per-instance Windows `Microsoft-Windows-DNS-Client` ETW real-time trace session.
/// Each instance owns a unique session name and trace handle, and never stops another instance's session.
pub struct DnsEtwMonitor {
    session_name: String,
    session_handle: Arc<AtomicU64>,
    events: Arc<Mutex<VecDeque<DnsEtwObservation>>>,
    running: Arc<AtomicBool>,
    status: Arc<Mutex<(DnsEtwStatus, String)>>,
    metrics: Arc<DnsEtwCounters>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

#[derive(Default)]
struct DnsEtwCounters {
    received_events: AtomicU64,
    dropped_events: AtomicU64,
    decode_errors: AtomicU64,
}

impl DnsEtwMonitor {
    pub fn start() -> Self {
        let seq = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
        let session_name = format!("RustrictAgentDnsEtw-{}-{}", std::process::id(), seq);
        let session_handle = Arc::new(AtomicU64::new(0));
        let events = Arc::new(Mutex::new(VecDeque::with_capacity(256)));
        let running = Arc::new(AtomicBool::new(true));
        let status = Arc::new(Mutex::new((
            DnsEtwStatus::Stopped,
            "Initializing ETW DNS monitor".to_string(),
        )));
        let metrics = Arc::new(DnsEtwCounters::default());

        #[cfg(windows)]
        let worker = {
            let sname = session_name.clone();
            let shandle = Arc::clone(&session_handle);
            let ev = Arc::clone(&events);
            let run = Arc::clone(&running);
            let st = Arc::clone(&status);
            let ctr = Arc::clone(&metrics);
            std::thread::Builder::new()
                .name(format!("rustrict-agent-dns-etw-{}", seq))
                .spawn(move || {
                    win_etw::run_dns_etw_loop(sname, shandle, ev, run, st, ctr);
                })
                .ok()
        };
        #[cfg(not(windows))]
        let worker = {
            *status.lock().unwrap() = (
                DnsEtwStatus::Unavailable,
                "Windows DNS Client ETW is only supported on Windows".to_string(),
            );
            None
        };

        Self {
            session_name,
            session_handle,
            events,
            running,
            status,
            metrics,
            worker: Mutex::new(worker),
        }
    }

    pub fn session_name(&self) -> &str {
        &self.session_name
    }

    pub fn metrics(&self) -> DnsEtwMetrics {
        DnsEtwMetrics {
            received_events: self.metrics.received_events.load(Ordering::Relaxed),
            dropped_events: self.metrics.dropped_events.load(Ordering::Relaxed),
            decode_errors: self.metrics.decode_errors.load(Ordering::Relaxed),
        }
    }

    pub fn drain_events(&self) -> Vec<DnsEtwObservation> {
        let mut guard = self.events.lock().unwrap();
        guard.drain(..).collect()
    }

    pub fn status(&self) -> (DnsEtwStatus, String) {
        self.status.lock().unwrap().clone()
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        #[cfg(windows)]
        win_etw::stop_session(
            &self.session_name,
            self.session_handle.load(Ordering::SeqCst),
        );
        if let Some(handle) = self.worker.lock().unwrap().take() {
            #[cfg(windows)]
            {
                for _ in 0..40 {
                    if handle.is_finished() {
                        break;
                    }
                    win_etw::stop_session(
                        &self.session_name,
                        self.session_handle.load(Ordering::SeqCst),
                    );
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            }
            let _ = handle.join();
        }
        let mut st = self.status.lock().unwrap();
        if matches!(
            st.0,
            DnsEtwStatus::SessionStarted
                | DnsEtwStatus::ProviderEnabled
                | DnsEtwStatus::ActivelyReceivingEvents
        ) {
            *st = (
                DnsEtwStatus::Stopped,
                "Windows DNS Client ETW stopped cleanly".to_string(),
            );
        }
    }
}

impl Drop for DnsEtwMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}

fn read_utf16le_z(buf: &[u8]) -> Option<(String, usize)> {
    let mut chars = Vec::new();
    let mut i = 0usize;
    while i + 1 < buf.len() {
        let code = u16::from_le_bytes([buf[i], buf[i + 1]]);
        i += 2;
        if code == 0 {
            let s = String::from_utf16(&chars)
                .ok()?
                .trim_end_matches('.')
                .to_string();
            return Some((s, i));
        }
        chars.push(code);
        if chars.len() > 255 {
            return None;
        }
    }
    None
}

/// Version-aware event-specific decoder for `Microsoft-Windows-DNS-Client` ETW events:
/// - Event ID 3006 (QueryStarted, v0..=2): `QueryName` (UnicodeString), `QueryType` (u32), ...
/// - Event ID 3008 (QueryCompleted, v0..=2): `QueryName` (UnicodeString), `QueryType` (u32), ...
/// - Event ID 3010 (SendQuery, v0..=2): `QueryName` (UnicodeString), `DnsServerIpAddress` (UnicodeString), ...
/// - Event ID 3020 (CachedResult, v0..=2): `QueryName` (UnicodeString), `QueryType` (u32), ...
pub fn parse_dns_etw_user_data_with_version(
    event_id: u16,
    event_version: u8,
    pid: u32,
    user_data: &[u8],
) -> Option<DnsEtwObservation> {
    if !matches!(event_id, 3006 | 3008 | 3010 | 3020) || event_version > 2 || user_data.len() < 4 {
        return None;
    }
    let (qname, next_off) = read_utf16le_z(user_data)?;
    if qname.is_empty() || !qname.is_ascii() {
        return None;
    }

    let mut encrypted_dns_hint = false;
    let query_type = match event_id {
        3006 | 3008 | 3020 => {
            if next_off + 4 > user_data.len() {
                return None;
            }
            u32::from_le_bytes([
                user_data[next_off],
                user_data[next_off + 1],
                user_data[next_off + 2],
                user_data[next_off + 3],
            ]) as u16
        }
        // Event 3010 carries DnsServerIpAddress / endpoint string rather than QueryType.
        3010 => {
            if let Some((server_str, _)) = read_utf16le_z(&user_data[next_off..]) {
                let lower = server_str.to_ascii_lowercase();
                if lower.starts_with("https://") || lower.ends_with(":853") {
                    encrypted_dns_hint = true;
                }
            }
            0
        }
        _ => return None,
    };

    Some(DnsEtwObservation {
        qname,
        query_type,
        source: format!("windows_dns_etw_{}", event_id),
        process_id: if pid > 0 { Some(pid) } else { None },
        process_name: None,
        encrypted_dns_hint,
    })
}

pub fn parse_dns_etw_user_data(
    event_id: u16,
    pid: u32,
    user_data: &[u8],
) -> Option<DnsEtwObservation> {
    parse_dns_etw_user_data_with_version(event_id, 0, pid, user_data)
}

#[cfg(windows)]
mod win_etw {
    use super::*;
    use std::ffi::c_void;

    const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;
    const EVENT_TRACE_REAL_TIME_MODE: u32 = 0x0000_0100;
    const EVENT_TRACE_CONTROL_STOP: u32 = 1;
    const EVENT_CONTROL_CODE_ENABLE_PROVIDER: u32 = 1;
    const PROCESS_TRACE_MODE_REAL_TIME: u32 = 0x0000_0100;
    const PROCESS_TRACE_MODE_EVENT_RECORD: u32 = 0x1000_0000;
    const ERROR_ACCESS_DENIED: u32 = 5;

    struct TraceCallbackContext {
        events: Arc<Mutex<VecDeque<DnsEtwObservation>>>,
        status: Arc<Mutex<(DnsEtwStatus, String)>>,
        metrics: Arc<DnsEtwCounters>,
    }

    const DNS_CLIENT_GUID: Guid = Guid {
        data1: 0x1C95126E,
        data2: 0x7EEA,
        data3: 0x49A9,
        data4: [0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D],
    };

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct WnodeHeader {
        buffer_size: u32,
        provider_id: u32,
        historical_context: u64,
        time_stamp: i64,
        guid: Guid,
        client_context: u32,
        flags: u32,
    }

    #[repr(C)]
    struct EventTraceProperties {
        wnode: WnodeHeader,
        buffer_size: u32,
        minimum_buffers: u32,
        maximum_buffers: u32,
        maximum_file_size: u32,
        log_file_mode: u32,
        flush_timer: u32,
        enable_flags: u32,
        age_limit: i32,
        number_of_buffers: u32,
        free_buffers: u32,
        events_lost: u32,
        buffers_written: u32,
        log_buffers_lost: u32,
        real_time_buffers_lost: u32,
        logger_thread_id: *mut c_void,
        log_file_name_offset: u32,
        logger_name_offset: u32,
    }

    #[repr(C)]
    struct EventHeader {
        size: u16,
        header_type: u16,
        flags: u16,
        event_property: u16,
        thread_id: u32,
        process_id: u32,
        time_stamp: i64,
        provider_id: Guid,
        event_descriptor_id: u16,
        event_descriptor_version: u8,
        event_descriptor_channel: u8,
        event_descriptor_level: u8,
        event_descriptor_opcode: u8,
        event_descriptor_task: u16,
        event_descriptor_keyword: u64,
        kernel_time: u32,
        user_time: u32,
        activity_id: Guid,
    }

    #[repr(C)]
    struct EventRecord {
        event_header: EventHeader,
        buffer_context: [u8; 4],
        extended_data_count: u16,
        user_data_length: u16,
        extended_data: *mut c_void,
        user_data: *const u8,
        user_context: *mut c_void,
    }

    #[repr(C)]
    struct EventTraceLogfileW {
        log_file_name: *mut u16,
        logger_name: *mut u16,
        current_time: i64,
        buffers_read: u32,
        process_trace_mode: u32,
        current_event: [u8; 88],
        log_file_header: [u8; 288],
        buffer_callback: *const c_void,
        buffer_size: u32,
        filled: u32,
        events_lost: u32,
        event_record_callback: Option<unsafe extern "system" fn(*mut EventRecord)>,
        is_kernel_trace: u32,
        context: *mut c_void,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn StartTraceW(
            trace_handle: *mut u64,
            instance_name: *const u16,
            properties: *mut EventTraceProperties,
        ) -> u32;
        fn ControlTraceW(
            trace_handle: u64,
            instance_name: *const u16,
            properties: *mut EventTraceProperties,
            control_code: u32,
        ) -> u32;
        fn EnableTraceEx2(
            trace_handle: u64,
            provider_id: *const Guid,
            control_code: u32,
            level: u8,
            match_any_keyword: u64,
            match_all_keyword: u64,
            timeout: u32,
            enable_parameters: *const c_void,
        ) -> u32;
        fn OpenTraceW(logfile: *mut EventTraceLogfileW) -> u64;
        fn ProcessTrace(
            handle_array: *const u64,
            handle_count: u32,
            start_time: *const i64,
            end_time: *const i64,
        ) -> u32;
        fn CloseTrace(trace_handle: u64) -> u32;
    }

    unsafe extern "system" fn on_event_record(record: *mut EventRecord) {
        if record.is_null() {
            return;
        }
        let rec = &*record;
        if rec.user_data.is_null() || rec.user_data_length == 0 || rec.user_context.is_null() {
            return;
        }
        let ctx = &*(rec.user_context as *const TraceCallbackContext);
        let event_id = rec.event_header.event_descriptor_id;
        let event_ver = rec.event_header.event_descriptor_version;
        let slice = std::slice::from_raw_parts(rec.user_data, rec.user_data_length as usize);

        if let Some(obs) = parse_dns_etw_user_data_with_version(
            event_id,
            event_ver,
            rec.event_header.process_id,
            slice,
        ) {
            ctx.metrics.received_events.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut q) = ctx.events.lock() {
                if q.len() >= 256 {
                    q.pop_front();
                    ctx.metrics.dropped_events.fetch_add(1, Ordering::Relaxed);
                }
                q.push_back(obs);
            }
            if let Ok(mut st) = ctx.status.lock() {
                if st.0 != DnsEtwStatus::ActivelyReceivingEvents {
                    *st = (
                        DnsEtwStatus::ActivelyReceivingEvents,
                        "Actively receiving Microsoft-Windows-DNS-Client ETW events".to_string(),
                    );
                }
            }
        } else if matches!(event_id, 3006 | 3008 | 3010 | 3020) {
            ctx.metrics.decode_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn alloc_properties_buf(session_name: &str) -> Vec<u8> {
        let props_size = std::mem::size_of::<EventTraceProperties>();
        let name_bytes = (session_name.len() + 1) * 2;
        let total = props_size + name_bytes + 64;
        let mut buf = vec![0u8; total];
        let props = unsafe { &mut *(buf.as_mut_ptr() as *mut EventTraceProperties) };
        props.wnode.buffer_size = total as u32;
        props.wnode.flags = WNODE_FLAG_TRACED_GUID;
        props.wnode.client_context = 1;
        props.log_file_mode = EVENT_TRACE_REAL_TIME_MODE;
        props.logger_name_offset = props_size as u32;
        buf
    }

    pub fn stop_session(session_name: &str, session_handle: u64) {
        let wide: Vec<u16> = session_name.encode_utf16().chain(Some(0)).collect();
        let mut buf = alloc_properties_buf(session_name);
        let props = buf.as_mut_ptr() as *mut EventTraceProperties;
        unsafe {
            ControlTraceW(
                session_handle,
                wide.as_ptr(),
                props,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
    }

    pub fn run_dns_etw_loop(
        session_name: String,
        session_handle_store: Arc<AtomicU64>,
        events: Arc<Mutex<VecDeque<DnsEtwObservation>>>,
        running: Arc<AtomicBool>,
        status: Arc<Mutex<(DnsEtwStatus, String)>>,
        metrics: Arc<DnsEtwCounters>,
    ) {
        if !running.load(Ordering::SeqCst) {
            return;
        }
        let wide: Vec<u16> = session_name.encode_utf16().chain(Some(0)).collect();

        let mut buf = alloc_properties_buf(&session_name);
        let props = buf.as_mut_ptr() as *mut EventTraceProperties;
        let mut session_handle: u64 = 0;
        let rc = unsafe { StartTraceW(&mut session_handle, wide.as_ptr(), props) };

        if rc == ERROR_ACCESS_DENIED {
            *status.lock().unwrap() = (
                DnsEtwStatus::RequiresElevation,
                "Windows DNS Client ETW requires Administrator or Performance Log Users privileges"
                    .to_string(),
            );
            return;
        } else if rc != 0 {
            *status.lock().unwrap() = (
                DnsEtwStatus::Failed,
                format!(
                    "StartTraceW({}) failed with Win32 error {}",
                    session_name, rc
                ),
            );
            return;
        }

        session_handle_store.store(session_handle, Ordering::SeqCst);
        *status.lock().unwrap() = (
            DnsEtwStatus::SessionStarted,
            format!("ETW session '{}' started", session_name),
        );

        let enable_rc = unsafe {
            EnableTraceEx2(
                session_handle,
                &DNS_CLIENT_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                4,
                0,
                0,
                0,
                std::ptr::null(),
            )
        };
        if enable_rc != 0 {
            *status.lock().unwrap() = (
                DnsEtwStatus::Failed,
                format!(
                    "EnableTraceEx2(DNS-Client) failed with Win32 error {}",
                    enable_rc
                ),
            );
            stop_session(&session_name, session_handle);
            return;
        }

        *status.lock().unwrap() = (
            DnsEtwStatus::ProviderEnabled,
            format!(
                "Provider Microsoft-Windows-DNS-Client enabled on '{}'",
                session_name
            ),
        );

        let cb_ctx = Box::new(TraceCallbackContext {
            events,
            status: Arc::clone(&status),
            metrics,
        });
        let cb_ctx_ptr = Box::into_raw(cb_ctx);

        let mut logger_name = wide.clone();
        let mut logfile: EventTraceLogfileW = unsafe { std::mem::zeroed() };
        logfile.logger_name = logger_name.as_mut_ptr();
        logfile.process_trace_mode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.event_record_callback = Some(on_event_record);
        logfile.context = cb_ctx_ptr as *mut c_void;

        let trace_handle = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle == u64::MAX {
            *status.lock().unwrap() = (
                DnsEtwStatus::Failed,
                "OpenTraceW failed for DNS Client ETW session".to_string(),
            );
            unsafe {
                drop(Box::from_raw(cb_ctx_ptr));
            }
            stop_session(&session_name, session_handle);
            return;
        }

        if !running.load(Ordering::SeqCst) {
            unsafe {
                CloseTrace(trace_handle);
                drop(Box::from_raw(cb_ctx_ptr));
            }
            stop_session(&session_name, session_handle);
            return;
        }

        let handles = [trace_handle];
        let _ = unsafe { ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null()) };
        unsafe {
            CloseTrace(trace_handle);
            drop(Box::from_raw(cb_ctx_ptr));
        }
        stop_session(&session_name, session_handle);
        session_handle_store.store(0, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_utf16z(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn unique_session_names_across_instances() {
        let m1 = DnsEtwMonitor::start();
        let m2 = DnsEtwMonitor::start();
        assert_ne!(m1.session_name(), m2.session_name());
        assert!(m1.session_name().starts_with("RustrictAgentDnsEtw-"));
        m1.stop();
        m2.stop();
    }

    #[test]
    fn ordinary_dns_etw_is_not_labeled_encrypted_and_version_is_checked() {
        let mut buf = encode_utf16z("api.example.com.");
        buf.extend_from_slice(&1u32.to_le_bytes()); // A record
        let obs = parse_dns_etw_user_data_with_version(3006, 0, 4242, &buf).expect("valid v0");
        assert_eq!(obs.qname, "api.example.com");
        assert_eq!(obs.query_type, 1);
        assert!(!obs.encrypted_dns_hint);

        // Unsupported future schema version is rejected cleanly
        assert!(parse_dns_etw_user_data_with_version(3006, 99, 4242, &buf).is_none());

        // Event 3010 with DoH endpoint sets encrypted_dns_hint = true
        let mut doh = encode_utf16z("dns.example.com");
        doh.extend_from_slice(&encode_utf16z("https://1.1.1.1/dns-query"));
        let doh_obs = parse_dns_etw_user_data_with_version(3010, 1, 100, &doh).expect("valid 3010");
        assert!(doh_obs.encrypted_dns_hint);
    }
}

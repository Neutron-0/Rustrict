use crate::dns_etw::{DnsEtwMonitor, DnsEtwObservation};
use crate::process_sockets::{collect_socket_snapshot, SocketAttribution};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Mutex;

/// System telemetry and operational metrics collected by the authorized endpoint agent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentTelemetry {
    pub device_id: String,
    pub hostname: String,
    pub os_version: String,
    pub cpu_usage_pct: f32,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtendedAgentTelemetry {
    pub device_id: String,
    pub hostname: String,
    pub os_version: String,
    pub cpu_usage_pct: f32,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub uptime_secs: u64,
    pub device_ips: Vec<String>,
    pub sockets: Vec<SocketAttribution>,
    pub dns_events: Vec<DnsEtwObservation>,
    pub active_apps: Vec<String>,
    pub attribution_warnings: Vec<String>,
    pub app_activity_enabled: bool,
}

/// Enrollment and controller connection parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfig {
    pub controller_url: String,
    pub enrollment_token: String,
    pub heartbeat_interval_secs: u64,
    #[serde(default = "default_true")]
    pub collect_app_activity: bool,
    #[serde(default)]
    pub explicit_device_id: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Default, Clone, Copy)]
struct CpuSample {
    idle: u64,
    kernel: u64,
    user: u64,
    initialized: bool,
}

/// Collects live OS health metrics and serializes periodic heartbeats.
pub struct TelemetryCollector {
    config: AgentConfig,
    device_id: String,
    hostname: String,
    prev_cpu: Mutex<CpuSample>,
}

#[cfg(windows)]
mod win_sysinfo {
    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    impl FileTime {
        fn to_u64(self) -> u64 {
            ((self.dw_high_date_time as u64) << 32) | (self.dw_low_date_time as u64)
        }
    }

    extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        fn GetTickCount64() -> u64;
        fn GetSystemTimes(
            lp_idle_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
    }

    pub fn memory_bytes() -> (u64, u64) {
        let mut status = MemoryStatusEx {
            dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
            dw_memory_load: 0,
            ull_total_phys: 0,
            ull_avail_phys: 0,
            ull_total_page_file: 0,
            ull_avail_page_file: 0,
            ull_total_virtual: 0,
            ull_avail_virtual: 0,
            ull_avail_extended_virtual: 0,
        };
        let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
        if ok != 0 && status.ull_total_phys > 0 {
            let used = status.ull_total_phys.saturating_sub(status.ull_avail_phys);
            (used, status.ull_total_phys)
        } else {
            (0, 0)
        }
    }

    pub fn uptime_secs() -> u64 {
        unsafe { GetTickCount64() / 1000 }
    }

    pub fn system_times() -> Option<(u64, u64, u64)> {
        let mut idle = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
        if ok != 0 {
            Some((idle.to_u64(), kernel.to_u64(), user.to_u64()))
        } else {
            None
        }
    }
}

fn get_or_create_stable_device_id() -> String {
    let id_path = if cfg!(windows) {
        let prog_data = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
        std::path::PathBuf::from(prog_data)
            .join("Rustrict")
            .join("agent_id")
    } else {
        std::path::PathBuf::from("/etc/rustrict/agent_id")
    };

    if let Ok(id) = std::fs::read_to_string(&id_path) {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    let mut rand_bytes = [0u8; 16];
    if getrandom::getrandom(&mut rand_bytes).is_err() {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        rand_bytes.copy_from_slice(&seed.to_be_bytes());
    }
    let hex_str: String = rand_bytes.iter().map(|b| format!("{:02x}", b)).collect();
    let new_id = format!("node-{}", hex_str);
    if let Some(parent) = id_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&id_path, &new_id);
    new_id
}

impl TelemetryCollector {
    pub fn new(config: AgentConfig) -> Self {
        let hostname = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "managed-node".into());
        let device_id = config
            .explicit_device_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(get_or_create_stable_device_id);

        #[allow(unused_mut)]
        let mut initial_cpu = CpuSample::default();
        #[cfg(windows)]
        if let Some((idle, kernel, user)) = win_sysinfo::system_times() {
            initial_cpu = CpuSample {
                idle,
                kernel,
                user,
                initialized: true,
            };
        }

        Self {
            config,
            device_id,
            hostname,
            prev_cpu: Mutex::new(initial_cpu),
        }
    }

    /// Queries real OS health parameters (CPU, memory, OS, uptime).
    pub fn collect_metrics(&self) -> AgentTelemetry {
        #[cfg(windows)]
        let (memory_used_bytes, memory_total_bytes, uptime_secs, cpu_usage_pct) = {
            let (used, total) = win_sysinfo::memory_bytes();
            let up = win_sysinfo::uptime_secs();
            let mut cpu_pct = 0.0f32;
            if let Some((idle, kernel, user)) = win_sysinfo::system_times() {
                let mut prev = self.prev_cpu.lock().unwrap();
                if prev.initialized {
                    let d_idle = idle.saturating_sub(prev.idle);
                    let d_kernel = kernel.saturating_sub(prev.kernel);
                    let d_user = user.saturating_sub(prev.user);
                    let d_total = d_kernel.saturating_add(d_user);
                    if d_total > 0 {
                        let busy = d_total.saturating_sub(d_idle);
                        cpu_pct = ((busy as f64 / d_total as f64) * 100.0) as f32;
                    }
                }
                *prev = CpuSample {
                    idle,
                    kernel,
                    user,
                    initialized: true,
                };
            }
            (used, total, up, cpu_pct)
        };

        #[cfg(not(windows))]
        let (memory_used_bytes, memory_total_bytes, uptime_secs, cpu_usage_pct) = {
            let _ = &self.prev_cpu;
            (0, 0, 0, 0.0)
        };

        AgentTelemetry {
            device_id: self.device_id.clone(),
            hostname: self.hostname.clone(),
            os_version: std::env::consts::OS.to_string(),
            cpu_usage_pct,
            memory_used_bytes,
            memory_total_bytes,
            uptime_secs,
        }
    }

    /// Collects extended OS + process-to-socket + optional DNS ETW telemetry.
    /// Never collects form inputs, clipboard, cookies, or authentication tokens.
    pub fn collect_extended_metrics(
        &self,
        etw_monitor: Option<&DnsEtwMonitor>,
    ) -> ExtendedAgentTelemetry {
        let base = self.collect_metrics();
        let (device_ips, sockets, mut warnings) = if self.config.collect_app_activity {
            let snap = collect_socket_snapshot();
            (snap.device_ips, snap.sockets, snap.warnings)
        } else {
            (
                Vec::new(),
                Vec::new(),
                vec!["Application activity telemetry disabled by configuration".into()],
            )
        };

        let mut dns_events = Vec::new();
        if self.config.collect_app_activity {
            if let Some(etw) = etw_monitor {
                let (st, msg) = etw.status();
                if st != crate::dns_etw::DnsEtwStatus::Active {
                    warnings.push(format!("DNS ETW ({:?}): {}", st, msg));
                }
                let pid_names: std::collections::HashMap<u32, String> = sockets
                    .iter()
                    .filter_map(|s| s.process_name.as_ref().map(|n| (s.pid, n.clone())))
                    .collect();
                for mut ev in etw.drain_events() {
                    if let Some(pid) = ev.process_id {
                        ev.process_name = pid_names.get(&pid).cloned();
                    }
                    dns_events.push(ev);
                }
            }
        }

        let mut apps = BTreeSet::new();
        for s in &sockets {
            if let Some(ref name) = s.process_name {
                apps.insert(name.clone());
            }
        }

        ExtendedAgentTelemetry {
            device_id: base.device_id,
            hostname: base.hostname,
            os_version: base.os_version,
            cpu_usage_pct: base.cpu_usage_pct,
            memory_used_bytes: base.memory_used_bytes,
            memory_total_bytes: base.memory_total_bytes,
            uptime_secs: base.uptime_secs,
            device_ips,
            sockets,
            dns_events,
            active_apps: apps.into_iter().collect(),
            attribution_warnings: warnings,
            app_activity_enabled: self.config.collect_app_activity,
        }
    }

    /// Formats an authenticated heartbeat payload for transmission to the Rustrict controller.
    pub fn format_heartbeat_payload(
        &self,
        telemetry: &AgentTelemetry,
    ) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(telemetry)
    }

    /// Transmits extended process/socket/DNS telemetry to the Rustrict controller endpoint.
    pub async fn send_extended_heartbeat(
        &self,
        client: &reqwest::Client,
        etw_monitor: Option<&DnsEtwMonitor>,
    ) -> Result<(), String> {
        if !self.config.controller_url.starts_with("http://127.0.0.1")
            && !self.config.controller_url.starts_with("http://localhost")
            && !self.config.controller_url.starts_with("https://")
        {
            return Err(
                "Insecure controller URL: HTTPS transport is required outside loopback".into(),
            );
        }

        let metrics = self.collect_extended_metrics(etw_monitor);
        let payload = serde_json::to_string(&metrics).map_err(|e| e.to_string())?;
        let res = client
            .post(&self.config.controller_url)
            .header("Content-Type", "application/json")
            .header("X-Rustrict-Device-Id", &metrics.device_id)
            .header(
                "Authorization",
                format!("Bearer {}", self.config.enrollment_token),
            )
            .body(payload)
            .send()
            .await
            .map_err(|e| e.to_string())?;

        if res.status().is_success() {
            Ok(())
        } else {
            Err(format!(
                "Controller rejected telemetry: HTTP {}",
                res.status()
            ))
        }
    }

    /// Transmits current system health metrics to the Rustrict controller endpoint.
    pub async fn send_heartbeat(&self, client: &reqwest::Client) -> Result<(), String> {
        if !self.config.controller_url.starts_with("http://127.0.0.1")
            && !self.config.controller_url.starts_with("http://localhost")
            && !self.config.controller_url.starts_with("https://")
        {
            return Err(
                "Insecure controller URL: HTTPS transport is required outside loopback".into(),
            );
        }

        let metrics = self.collect_metrics();
        let payload = self
            .format_heartbeat_payload(&metrics)
            .map_err(|e| e.to_string())?;
        let res = client
            .post(&self.config.controller_url)
            .header("Content-Type", "application/json")
            .header(
                "Authorization",
                format!("Bearer {}", self.config.enrollment_token),
            )
            .body(payload)
            .send()
            .await
            .map_err(|e| e.to_string())?;

        if res.status().is_success() {
            Ok(())
        } else {
            Err(format!(
                "Controller rejected heartbeat: HTTP {}",
                res.status()
            ))
        }
    }
}

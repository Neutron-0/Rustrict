use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SocketAttributionStatus {
    Attributed,
    LocalBindingOnly,
    Unattributed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketAttribution {
    pub protocol: String,
    pub ip_family: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: String,
    pub pid: u32,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
    pub attribution_status: SocketAttributionStatus,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SocketSnapshot {
    pub device_ips: Vec<String>,
    pub sockets: Vec<SocketAttribution>,
    pub warnings: Vec<String>,
}

/// Collects live IPv4 & IPv6 TCP/UDP socket-to-PID attributions and local IP addresses.
/// TCP connections provide verified remote endpoints; unconnected UDP sockets are
/// honestly marked `LocalBindingOnly` rather than fabricating remote addresses.
pub fn collect_socket_snapshot() -> SocketSnapshot {
    #[cfg(windows)]
    {
        win_impl::collect()
    }
    #[cfg(not(windows))]
    {
        SocketSnapshot {
            device_ips: Vec::new(),
            sockets: Vec::new(),
            warnings: vec!["Process-to-socket attribution requires Windows IP Helper APIs".into()],
        }
    }
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ffi::c_void;

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    const UDP_TABLE_OWNER_PID: u32 = 1;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcpRowOwnerPid {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcp6RowOwnerPid {
        uc_local_addr: [u8; 16],
        dw_local_scope_id: u32,
        dw_local_port: u32,
        uc_remote_addr: [u8; 16],
        dw_remote_scope_id: u32,
        dw_remote_port: u32,
        dw_state: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibUdpRowOwnerPid {
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibUdp6RowOwnerPid {
        uc_local_addr: [u8; 16],
        dw_local_scope_id: u32,
        dw_local_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIpAddrRow {
        dw_addr: u32,
        dw_index: u32,
        dw_mask: u32,
        dw_bcast_addr: u32,
        dw_reasm_size: u32,
        unused1: u16,
        w_type: u16,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
        fn GetExtendedUdpTable(
            p_udp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: u32,
            reserved: u32,
        ) -> u32;
        fn GetIpAddrTable(p_ip_addr_table: *mut c_void, pdw_size: *mut u32, b_order: i32) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
    }

    fn dword_to_ipv4(val: u32) -> Ipv4Addr {
        Ipv4Addr::from(val.to_ne_bytes())
    }

    fn dword_port_to_u16(val: u32) -> u16 {
        u16::from_be((val & 0xffff) as u16)
    }

    fn tcp_state_name(state: u32) -> &'static str {
        match state {
            1 => "CLOSED",
            2 => "LISTEN",
            3 => "SYN_SENT",
            4 => "SYN_RCVD",
            5 => "ESTABLISHED",
            6 => "FIN_WAIT1",
            7 => "FIN_WAIT2",
            8 => "CLOSE_WAIT",
            9 => "CLOSING",
            10 => "LAST_ACK",
            11 => "TIME_WAIT",
            12 => "DELETE_TCB",
            _ => "UNKNOWN",
        }
    }

    fn resolve_process_identity(
        pid: u32,
        cache: &mut HashMap<u32, (Option<String>, Option<String>)>,
        access_denied_pids: &mut usize,
    ) -> (Option<String>, Option<String>) {
        if let Some(cached) = cache.get(&pid) {
            return cached.clone();
        }
        if pid == 0 {
            let v = (Some("System Idle Process".to_string()), None);
            cache.insert(pid, v.clone());
            return v;
        }
        if pid == 4 {
            let v = (Some("System".to_string()), None);
            cache.insert(pid, v.clone());
            return v;
        }

        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            *access_denied_pids += 1;
            let v = (None, None);
            cache.insert(pid, v.clone());
            return v;
        }

        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
        unsafe {
            CloseHandle(handle);
        }

        let res = if ok != 0 && len > 0 {
            let path = String::from_utf16_lossy(&buf[..len as usize]);
            let name = std::path::Path::new(&path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string());
            (name, Some(path))
        } else {
            (None, None)
        };
        cache.insert(pid, res.clone());
        res
    }

    fn collect_local_ipv4s() -> Vec<String> {
        let mut size = 0u32;
        let rc = unsafe { GetIpAddrTable(std::ptr::null_mut(), &mut size, 0) };
        if rc != ERROR_INSUFFICIENT_BUFFER || size < 4 {
            return Vec::new();
        }
        let mut buf = vec![0u8; size as usize];
        let rc2 = unsafe { GetIpAddrTable(buf.as_mut_ptr() as *mut c_void, &mut size, 0) };
        if rc2 != 0 {
            return Vec::new();
        }
        let num_entries = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let row_size = std::mem::size_of::<MibIpAddrRow>();
        let mut ips = Vec::new();
        for i in 0..num_entries {
            let off = 4 + i * row_size;
            if off + row_size > buf.len() {
                break;
            }
            let row =
                unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const MibIpAddrRow) };
            let ip = dword_to_ipv4(row.dw_addr);
            if !ip.is_loopback() && !ip.is_unspecified() {
                ips.push(ip.to_string());
            }
        }
        ips
    }

    pub fn collect() -> SocketSnapshot {
        let mut warnings = Vec::new();
        let mut pid_cache = HashMap::new();
        let mut access_denied_pids = 0usize;
        let mut sockets = Vec::new();
        let mut device_ips = collect_local_ipv4s();

        // 1a. IPv4 TCP Table
        let mut tcp_size = 0u32;
        let rc = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut tcp_size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc == ERROR_INSUFFICIENT_BUFFER && tcp_size >= 4 {
            let mut buf = vec![0u8; tcp_size as usize];
            let rc2 = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut tcp_size,
                    0,
                    AF_INET,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if rc2 == 0 {
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
                for i in 0..count.min(2048) {
                    let off = 4 + i * row_size;
                    if off + row_size > buf.len() {
                        break;
                    }
                    let row = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(off) as *const MibTcpRowOwnerPid)
                    };
                    let remote_ip = dword_to_ipv4(row.dw_remote_addr);
                    let state = tcp_state_name(row.dw_state);
                    if state == "LISTEN" || remote_ip.is_unspecified() || remote_ip.is_loopback() {
                        continue;
                    }
                    let (process_name, executable_path) = resolve_process_identity(
                        row.dw_owning_pid,
                        &mut pid_cache,
                        &mut access_denied_pids,
                    );
                    sockets.push(SocketAttribution {
                        protocol: "TCP".to_string(),
                        ip_family: "IPv4".to_string(),
                        local_ip: dword_to_ipv4(row.dw_local_addr).to_string(),
                        local_port: dword_port_to_u16(row.dw_local_port),
                        remote_ip: remote_ip.to_string(),
                        remote_port: dword_port_to_u16(row.dw_remote_port),
                        state: state.to_string(),
                        pid: row.dw_owning_pid,
                        process_name,
                        executable_path,
                        attribution_status: SocketAttributionStatus::Attributed,
                    });
                }
            } else {
                warnings.push(format!(
                    "GetExtendedTcpTable(AF_INET) failed: Win32 {}",
                    rc2
                ));
            }
        }

        // 1b. IPv6 TCP Table
        let mut tcp6_size = 0u32;
        let rc = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut tcp6_size,
                0,
                AF_INET6,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc == ERROR_INSUFFICIENT_BUFFER && tcp6_size >= 4 {
            let mut buf = vec![0u8; tcp6_size as usize];
            let rc2 = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut tcp6_size,
                    0,
                    AF_INET6,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if rc2 == 0 {
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_size = std::mem::size_of::<MibTcp6RowOwnerPid>();
                for i in 0..count.min(2048) {
                    let off = 4 + i * row_size;
                    if off + row_size > buf.len() {
                        break;
                    }
                    let row = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(off) as *const MibTcp6RowOwnerPid)
                    };
                    let local_ip = Ipv6Addr::from(row.uc_local_addr);
                    let remote_ip = Ipv6Addr::from(row.uc_remote_addr);
                    let state = tcp_state_name(row.dw_state);
                    if !local_ip.is_loopback() && !local_ip.is_unspecified() {
                        let s = local_ip.to_string();
                        if !device_ips.contains(&s) {
                            device_ips.push(s);
                        }
                    }
                    if state == "LISTEN" || remote_ip.is_unspecified() || remote_ip.is_loopback() {
                        continue;
                    }
                    let (process_name, executable_path) = resolve_process_identity(
                        row.dw_owning_pid,
                        &mut pid_cache,
                        &mut access_denied_pids,
                    );
                    sockets.push(SocketAttribution {
                        protocol: "TCP".to_string(),
                        ip_family: "IPv6".to_string(),
                        local_ip: local_ip.to_string(),
                        local_port: dword_port_to_u16(row.dw_local_port),
                        remote_ip: remote_ip.to_string(),
                        remote_port: dword_port_to_u16(row.dw_remote_port),
                        state: state.to_string(),
                        pid: row.dw_owning_pid,
                        process_name,
                        executable_path,
                        attribution_status: SocketAttributionStatus::Attributed,
                    });
                }
            }
        }

        // 2a. IPv4 UDP Table (local bindings only — OS table does not expose remote endpoint)
        let mut udp_size = 0u32;
        let rc = unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut udp_size,
                0,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc == ERROR_INSUFFICIENT_BUFFER && udp_size >= 4 {
            let mut buf = vec![0u8; udp_size as usize];
            let rc2 = unsafe {
                GetExtendedUdpTable(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut udp_size,
                    0,
                    AF_INET,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
            if rc2 == 0 {
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_size = std::mem::size_of::<MibUdpRowOwnerPid>();
                for i in 0..count.min(1024) {
                    let off = 4 + i * row_size;
                    if off + row_size > buf.len() {
                        break;
                    }
                    let row = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(off) as *const MibUdpRowOwnerPid)
                    };
                    let local_ip = dword_to_ipv4(row.dw_local_addr);
                    if local_ip.is_loopback() {
                        continue;
                    }
                    let (process_name, executable_path) = resolve_process_identity(
                        row.dw_owning_pid,
                        &mut pid_cache,
                        &mut access_denied_pids,
                    );
                    sockets.push(SocketAttribution {
                        protocol: "UDP".to_string(),
                        ip_family: "IPv4".to_string(),
                        local_ip: local_ip.to_string(),
                        local_port: dword_port_to_u16(row.dw_local_port),
                        remote_ip: String::new(),
                        remote_port: 0,
                        state: "LOCAL_BINDING_ONLY".to_string(),
                        pid: row.dw_owning_pid,
                        process_name,
                        executable_path,
                        attribution_status: SocketAttributionStatus::LocalBindingOnly,
                    });
                }
            } else {
                warnings.push(format!(
                    "GetExtendedUdpTable(AF_INET) failed: Win32 {}",
                    rc2
                ));
            }
        }

        // 2b. IPv6 UDP Table (local bindings only)
        let mut udp6_size = 0u32;
        let rc = unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut udp6_size,
                0,
                AF_INET6,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc == ERROR_INSUFFICIENT_BUFFER && udp6_size >= 4 {
            let mut buf = vec![0u8; udp6_size as usize];
            let rc2 = unsafe {
                GetExtendedUdpTable(
                    buf.as_mut_ptr() as *mut c_void,
                    &mut udp6_size,
                    0,
                    AF_INET6,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
            if rc2 == 0 {
                let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let row_size = std::mem::size_of::<MibUdp6RowOwnerPid>();
                for i in 0..count.min(1024) {
                    let off = 4 + i * row_size;
                    if off + row_size > buf.len() {
                        break;
                    }
                    let row = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(off) as *const MibUdp6RowOwnerPid)
                    };
                    let local_ip = Ipv6Addr::from(row.uc_local_addr);
                    if local_ip.is_loopback() {
                        continue;
                    }
                    let (process_name, executable_path) = resolve_process_identity(
                        row.dw_owning_pid,
                        &mut pid_cache,
                        &mut access_denied_pids,
                    );
                    sockets.push(SocketAttribution {
                        protocol: "UDP".to_string(),
                        ip_family: "IPv6".to_string(),
                        local_ip: local_ip.to_string(),
                        local_port: dword_port_to_u16(row.dw_local_port),
                        remote_ip: String::new(),
                        remote_port: 0,
                        state: "LOCAL_BINDING_ONLY".to_string(),
                        pid: row.dw_owning_pid,
                        process_name,
                        executable_path,
                        attribution_status: SocketAttributionStatus::LocalBindingOnly,
                    });
                }
            }
        }

        if access_denied_pids > 0 {
            warnings.push(format!(
                "{} protected/exited PIDs could not be resolved (OpenProcess denied or exited)",
                access_denied_pids
            ));
        }
        warnings.push(
            "UDP sockets report local bindings only; remote UDP endpoints are never fabricated without kernel/ETW flow evidence."
                .to_string(),
        );

        SocketSnapshot {
            device_ips,
            sockets,
            warnings,
        }
    }
}

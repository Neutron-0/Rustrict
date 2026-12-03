use crate::types::MacAddress;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::ffi::CString;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

pub struct PassiveIdentitySniffer {
    entries: Arc<RwLock<HashMap<Ipv4Addr, (MacAddress, String)>>>,
    running: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    arp_alerts: Arc<parking_lot::Mutex<Vec<crate::defense::ArpAlert>>>,
}

impl PassiveIdentitySniffer {
    pub fn new_inactive() -> Self {
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
            running: Arc::new(AtomicBool::new(false)),
            handle: None,
            arp_alerts: Arc::new(parking_lot::Mutex::new(Vec::new())),
        }
    }

    pub fn new(device_path: &str) -> Self {
        let entries = Arc::new(RwLock::new(HashMap::new()));
        let running = Arc::new(AtomicBool::new(true));
        let arp_alerts = Arc::new(parking_lot::Mutex::new(Vec::new()));

        let entries_clone = Arc::clone(&entries);
        let running_clone = Arc::clone(&running);
        let arp_alerts_clone = Arc::clone(&arp_alerts);
        let dev_str = device_path.to_string();

        let handle = thread::spawn(move || {
            run_passive_loop(&dev_str, entries_clone, running_clone, arp_alerts_clone);
        });

        Self {
            entries,
            running,
            handle: Some(handle),
            arp_alerts,
        }
    }

    pub fn get_name(&self, ip: Ipv4Addr) -> Option<String> {
        self.entries.read().get(&ip).map(|(_, name)| name.clone())
    }

    pub fn get_all_entries(&self) -> Vec<(Ipv4Addr, MacAddress, String)> {
        self.entries
            .read()
            .iter()
            .map(|(&ip, (mac, name))| (ip, *mac, name.clone()))
            .collect()
    }

    pub fn arp_alerts(&self) -> Vec<crate::defense::ArpAlert> {
        self.arp_alerts.lock().clone()
    }

    pub fn drain_arp_alerts(&self) -> Vec<crate::defense::ArpAlert> {
        let mut guard = self.arp_alerts.lock();
        std::mem::take(&mut *guard)
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for PassiveIdentitySniffer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_passive_loop(
    device_path: &str,
    entries: Arc<RwLock<HashMap<Ipv4Addr, (MacAddress, String)>>>,
    running: Arc<AtomicBool>,
    arp_alerts: Arc<parking_lot::Mutex<Vec<crate::defense::ArpAlert>>>,
) {
    type PcapOpenLiveFn = unsafe extern "C" fn(
        device: *const i8,
        snaplen: i32,
        promisc: i32,
        to_ms: i32,
        errbuf: *mut i8,
    ) -> *mut std::ffi::c_void;

    type PcapNextExFn = unsafe extern "C" fn(
        p: *mut std::ffi::c_void,
        pkt_header: *mut *mut std::ffi::c_void,
        pkt_data: *mut *const u8,
    ) -> i32;

    type PcapCloseFn = unsafe extern "C" fn(p: *mut std::ffi::c_void);

    let h_module = crate::platform::load_safe_system_or_app_dll("wpcap.dll");
    if h_module.is_null() {
        return;
    }

    let open_fn: PcapOpenLiveFn = unsafe {
        let name = CString::new("pcap_open_live").unwrap();
        let addr = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            h_module,
            name.as_ptr() as *const u8,
        );
        match addr {
            Some(f) => {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, PcapOpenLiveFn>(f)
            }
            None => {
                crate::platform::free_library(h_module);
                return;
            }
        }
    };

    let next_ex_fn: PcapNextExFn = unsafe {
        let name = CString::new("pcap_next_ex").unwrap();
        let addr = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            h_module,
            name.as_ptr() as *const u8,
        );
        match addr {
            Some(f) => std::mem::transmute::<unsafe extern "system" fn() -> isize, PcapNextExFn>(f),
            None => {
                crate::platform::free_library(h_module);
                return;
            }
        }
    };

    let close_fn: PcapCloseFn = unsafe {
        let name = CString::new("pcap_close").unwrap();
        let addr = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            h_module,
            name.as_ptr() as *const u8,
        );
        match addr {
            Some(f) => std::mem::transmute::<unsafe extern "system" fn() -> isize, PcapCloseFn>(f),
            None => {
                crate::platform::free_library(h_module);
                return;
            }
        }
    };

    let c_dev = CString::new(device_path).unwrap();
    let mut errbuf = [0i8; 256];
    // Open with 200ms timeout for non-blocking loop
    let pcap_handle = unsafe { open_fn(c_dev.as_ptr(), 1500, 1, 200, errbuf.as_mut_ptr()) };
    if pcap_handle.is_null() {
        unsafe {
            crate::platform::free_library(h_module);
        }
        return;
    }

    let mut arp_detector = crate::defense::ArpSpoofDetector::new();

    while running.load(Ordering::Relaxed) {
        let mut header_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut data_ptr: *const u8 = std::ptr::null();

        let res = unsafe { next_ex_fn(pcap_handle, &mut header_ptr, &mut data_ptr) };
        if res == 1 && !data_ptr.is_null() && !header_ptr.is_null() {
            let caplen = unsafe { *(header_ptr.offset(8) as *const u32) } as usize;
            let pkt_slice = unsafe { std::slice::from_raw_parts(data_ptr, caplen) };

            if let Some((ip, mac, hostname)) = parse_dhcp_or_broadcast(pkt_slice) {
                let mut map = entries.write();
                // Bound the unauthenticated identity table so a rogue DHCP/ARP
                // sender cannot inflate it without limit.
                if map.len() < 4096 || map.contains_key(&ip) {
                    map.insert(ip, (mac, hostname));
                }
            }

            if let Some((ip, mac, opcode)) = parse_arp_packet(pkt_slice) {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                if let Some(alert) = arp_detector.process_arp_packet(ip, mac, opcode, now) {
                    let mut alerts = arp_alerts.lock();
                    if alerts.len() >= 100 {
                        alerts.remove(0);
                    }
                    alerts.push(alert);
                }
            }
        }
    }

    unsafe {
        close_fn(pcap_handle);
        crate::platform::free_library(h_module);
    }
}

/// Parses ARP frame to detect sender IP and sender MAC address mappings.
pub fn parse_arp_packet(data: &[u8]) -> Option<(Ipv4Addr, MacAddress, u16)> {
    if data.len() < 42 {
        return None;
    }
    let eth_proto = u16::from_be_bytes([data[12], data[13]]);
    if eth_proto != 0x0806 {
        return None;
    }
    let htype = u16::from_be_bytes([data[14], data[15]]);
    let ptype = u16::from_be_bytes([data[16], data[17]]);
    let hlen = data[18];
    let plen = data[19];
    if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 {
        return None;
    }
    let opcode = u16::from_be_bytes([data[20], data[21]]);
    let sender_mac = MacAddress([data[22], data[23], data[24], data[25], data[26], data[27]]);
    let sender_ip = Ipv4Addr::new(data[28], data[29], data[30], data[31]);
    if sender_ip.is_unspecified() || sender_mac.is_zero() || sender_mac.is_broadcast() {
        return None;
    }
    Some((sender_ip, sender_mac, opcode))
}

/// Parses DHCP Option 12 (Host Name) or NetBIOS Host Announcements
pub fn parse_dhcp_or_broadcast(data: &[u8]) -> Option<(Ipv4Addr, MacAddress, String)> {
    // Ethernet header: 14 bytes
    if data.len() < 14 + 20 + 8 {
        return None;
    }

    let eth_proto = u16::from_be_bytes([data[12], data[13]]);
    if eth_proto != 0x0800 {
        return None; // IPv4 only
    }

    let eth_src_mac = MacAddress([data[6], data[7], data[8], data[9], data[10], data[11]]);

    let ip_data = &data[14..];
    let ip_proto = ip_data[9];
    if ip_proto != 17 {
        return None; // UDP only
    }

    let src_ip = Ipv4Addr::new(ip_data[12], ip_data[13], ip_data[14], ip_data[15]);

    let ip_hl = ((ip_data[0] & 0x0f) * 4) as usize;
    if ip_data.len() < ip_hl + 8 {
        return None;
    }

    let udp_data = &ip_data[ip_hl..];
    let src_port = u16::from_be_bytes([udp_data[0], udp_data[1]]);
    let dst_port = u16::from_be_bytes([udp_data[2], udp_data[3]]);
    let udp_payload = &udp_data[8..];

    // Check DHCP (ports 67 or 68)
    if (src_port == 67 || src_port == 68 || dst_port == 67 || dst_port == 68)
        && udp_payload.len() > 240
    {
        // DHCP Magic Cookie: 0x63, 0x82, 0x53, 0x63 at offset 236
        if udp_payload[236..240] == [0x63, 0x82, 0x53, 0x63] {
            // Client Hardware Address (chaddr) in DHCP packet is at offset 28..34 in udp_payload
            let chaddr = MacAddress([
                udp_payload[28],
                udp_payload[29],
                udp_payload[30],
                udp_payload[31],
                udp_payload[32],
                udp_payload[33],
            ]);
            let client_mac = if chaddr != MacAddress::ZERO && chaddr != MacAddress::BROADCAST {
                chaddr
            } else {
                eth_src_mac
            };

            // Client IP at offset 12 (ciaddr) or yiaddr at offset 16
            let ciaddr = Ipv4Addr::new(
                udp_payload[12],
                udp_payload[13],
                udp_payload[14],
                udp_payload[15],
            );
            let yiaddr = Ipv4Addr::new(
                udp_payload[16],
                udp_payload[17],
                udp_payload[18],
                udp_payload[19],
            );
            let mut target_ip = if ciaddr != Ipv4Addr::UNSPECIFIED {
                ciaddr
            } else if yiaddr != Ipv4Addr::UNSPECIFIED {
                yiaddr
            } else if src_ip != Ipv4Addr::UNSPECIFIED {
                src_ip
            } else {
                Ipv4Addr::UNSPECIFIED
            };

            let mut hostname = None;

            // Traverse Options starting at offset 240
            let mut opt_idx = 240;
            while opt_idx + 2 <= udp_payload.len() {
                let tag = udp_payload[opt_idx];
                if tag == 255 {
                    break; // End of options
                }
                if tag == 0 {
                    opt_idx += 1; // Pad
                    continue;
                }

                let opt_len = udp_payload[opt_idx + 1] as usize;
                opt_idx += 2;

                if opt_idx + opt_len > udp_payload.len() {
                    break;
                }

                // Option 50: Requested IP Address (4 bytes)
                if tag == 50 && opt_len == 4 && target_ip == Ipv4Addr::UNSPECIFIED {
                    target_ip = Ipv4Addr::new(
                        udp_payload[opt_idx],
                        udp_payload[opt_idx + 1],
                        udp_payload[opt_idx + 2],
                        udp_payload[opt_idx + 3],
                    );
                }

                // Option 12: Host Name
                if tag == 12 && opt_len > 0 && opt_len < 64 {
                    let host_bytes = &udp_payload[opt_idx..opt_idx + opt_len];
                    let name = String::from_utf8_lossy(host_bytes).trim().to_string();
                    if !name.is_empty() {
                        hostname = Some(name);
                    }
                }

                opt_idx += opt_len;
            }

            if let Some(name) = hostname {
                if target_ip != Ipv4Addr::UNSPECIFIED {
                    return Some((target_ip, client_mac, name));
                }
            }
        }
    }

    None
}

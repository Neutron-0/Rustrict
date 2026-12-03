use crate::spoofer::craft_arp_reply;
use crate::types::MacAddress;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheHealth {
    Healthy,
    Poisoned,
    Unknown,
}

pub struct ArpGuard {
    pub gateway_ip: Ipv4Addr,
    pub gateway_mac: MacAddress,
}

impl ArpGuard {
    pub fn new(gateway_ip: Ipv4Addr, gateway_mac: MacAddress) -> Self {
        Self {
            gateway_ip,
            gateway_mac,
        }
    }

    pub fn format_netsh_lock_command(&self, iface_name: &str) -> String {
        let mac_str = format!(
            "{:02x}-{:02x}-{:02x}-{:02x}-{:02x}-{:02x}",
            self.gateway_mac.0[0],
            self.gateway_mac.0[1],
            self.gateway_mac.0[2],
            self.gateway_mac.0[3],
            self.gateway_mac.0[4],
            self.gateway_mac.0[5]
        );
        format!(
            "netsh interface ipv4 add neighbors \"{}\" {} {} store=active",
            iface_name, self.gateway_ip, mac_str
        )
    }

    pub fn format_netsh_unlock_command(&self, iface_name: &str) -> String {
        format!(
            "netsh interface ipv4 delete neighbors \"{}\" {}",
            iface_name, self.gateway_ip
        )
    }

    pub fn is_cache_healthy(&self, cache: &[(Ipv4Addr, MacAddress)]) -> bool {
        self.cache_health(cache) != CacheHealth::Poisoned
    }

    /// Distinguishes a healthy pin from a missing entry, which must be re-pinned
    /// rather than reported as healthy.
    pub fn cache_health(&self, cache: &[(Ipv4Addr, MacAddress)]) -> CacheHealth {
        for (ip, mac) in cache {
            if *ip == self.gateway_ip {
                return if *mac == self.gateway_mac {
                    CacheHealth::Healthy
                } else {
                    CacheHealth::Poisoned
                };
            }
        }
        CacheHealth::Unknown
    }

    pub fn craft_healing_garp_reply(&self) -> Vec<u8> {
        // Gratuitous ARP reply: Sender IP = gateway_ip, Target IP = gateway_ip,
        // Sender MAC = gateway_mac, Target MAC = Broadcast
        craft_arp_reply(
            MacAddress::BROADCAST,
            self.gateway_mac,
            self.gateway_ip,
            self.gateway_mac,
            self.gateway_ip,
            MacAddress::BROADCAST,
        )
        .to_vec()
    }

    /// Executes `netsh interface ipv4 add neighbors` on Windows to pin the gateway MAC.
    pub fn apply_windows_neighbor_lock(&self, iface_name: &str) -> Result<String, String> {
        let mac_str = format!(
            "{:02x}-{:02x}-{:02x}-{:02x}-{:02x}-{:02x}",
            self.gateway_mac.0[0],
            self.gateway_mac.0[1],
            self.gateway_mac.0[2],
            self.gateway_mac.0[3],
            self.gateway_mac.0[4],
            self.gateway_mac.0[5]
        );
        let ip_str = self.gateway_ip.to_string();
        let out = std::process::Command::new("netsh")
            .args([
                "interface",
                "ipv4",
                "add",
                "neighbors",
                iface_name,
                &ip_str,
                &mac_str,
                "store=active",
            ])
            .output()
            .map_err(|e| format!("Failed to invoke netsh: {}", e))?;
        if out.status.success() {
            #[cfg(windows)]
            let _ = crate::platform::record_neighbor_pin_journal(iface_name, self.gateway_ip);
            Ok(format!(
                "Pinned {} -> {} on '{}'",
                ip_str, mac_str, iface_name
            ))
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            Err(format!(
                "netsh failed (requires Administrator): {} {}",
                stdout.trim(),
                stderr.trim()
            ))
        }
    }

    /// Executes `netsh interface ipv4 delete neighbors` on Windows to release the static pin.
    pub fn remove_windows_neighbor_lock(&self, iface_name: &str) -> Result<String, String> {
        let ip_str = self.gateway_ip.to_string();
        let out = std::process::Command::new("netsh")
            .args([
                "interface",
                "ipv4",
                "delete",
                "neighbors",
                iface_name,
                &ip_str,
            ])
            .output()
            .map_err(|e| format!("Failed to invoke netsh: {}", e))?;
        if out.status.success() {
            #[cfg(windows)]
            let _ = crate::platform::remove_neighbor_pin_journal(iface_name, self.gateway_ip);
            Ok(format!(
                "Released static ARP pin for {} on '{}'",
                ip_str, iface_name
            ))
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            Err(format!("netsh failed: {} {}", stdout.trim(), stderr.trim()))
        }
    }
}

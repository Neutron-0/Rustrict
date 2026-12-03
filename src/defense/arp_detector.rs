use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::types::MacAddress;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArpAlert {
    ConflictingMacMapping {
        ip: Ipv4Addr,
        old_mac: MacAddress,
        new_mac: MacAddress,
    },
}

#[derive(Debug, Clone)]
struct BindingRecord {
    mac: MacAddress,
    last_seen: u64,
    last_alert_at: u64,
}

/// Minimum spacing between alerts for the same flapping IP.
const ALERT_COOLDOWN_SECS: u64 = 10;
/// A binding absent for this long is treated as a legitimate re-assignment.
const BINDING_REBIND_SECS: u64 = 3_600;

/// Passive ARP spoofing and cache poisoning detector.
pub struct ArpSpoofDetector {
    bindings: HashMap<Ipv4Addr, BindingRecord>,
}

impl Default for ArpSpoofDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl ArpSpoofDetector {
    pub fn new() -> Self {
        Self {
            bindings: HashMap::new(),
        }
    }

    /// Evaluates an observed ARP mapping. If the IP was already bound to a different MAC,
    /// emits a ConflictingMacMapping security alert.
    pub fn process_arp_entry(
        &mut self,
        ip: Ipv4Addr,
        mac: MacAddress,
        now: u64,
    ) -> Option<ArpAlert> {
        // Backwards-compatible entry point; callers that see raw frames should
        // use `process_arp_packet` so requests cannot seed the baseline.
        self.process_arp_packet(ip, mac, 2, now)
    }

    /// Evaluates a raw ARP observation. Only replies (opcode 2) may establish or
    /// change the baseline; requests are trivially forged and must not.
    pub fn process_arp_packet(
        &mut self,
        ip: Ipv4Addr,
        mac: MacAddress,
        opcode: u16,
        now: u64,
    ) -> Option<ArpAlert> {
        if opcode != 2 {
            return None;
        }

        if let Some(existing) = self.bindings.get_mut(&ip) {
            if existing.mac != mac {
                // A long absence looks like DHCP re-assignment, not poisoning.
                if now.saturating_sub(existing.last_seen) > BINDING_REBIND_SECS
                    || now < existing.last_seen
                {
                    existing.mac = mac;
                    existing.last_seen = now;
                    return None;
                }

                // Keep the confirmed baseline and alert at most once per window,
                // so an attacker alternating MACs cannot flood the alert buffer
                // or evict the real history.
                existing.last_seen = now;
                if now.saturating_sub(existing.last_alert_at) < ALERT_COOLDOWN_SECS {
                    return None;
                }
                existing.last_alert_at = now;
                return Some(ArpAlert::ConflictingMacMapping {
                    ip,
                    old_mac: existing.mac,
                    new_mac: mac,
                });
            }
            existing.last_seen = now;
            None
        } else {
            self.bindings.insert(
                ip,
                BindingRecord {
                    mac,
                    last_seen: now,
                    last_alert_at: 0,
                },
            );
            None
        }
    }
}

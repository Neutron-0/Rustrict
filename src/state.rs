use crate::core::scope::ScopeManager;
use crate::gateway::admin::credentials::{dpapi_decrypt, dpapi_encrypt};
use crate::types::{Direction, Host};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

type HmacSha256 = Hmac<Sha256>;

fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn compute_hmac(key: &[u8], data: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    mac.update(data);
    hex_encode(&mac.finalize().into_bytes())
}

fn verify_hmac(key: &[u8], data: &[u8], expected_hex: &str) -> bool {
    let mut mac = match HmacSha256::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => return false,
    };
    mac.update(data);
    let expected_bytes = match hex_decode(expected_hex) {
        Some(b) => b,
        None => return false,
    };
    mac.verify_slice(&expected_bytes).is_ok()
}

fn get_or_create_hmac_key() -> Result<Vec<u8>, String> {
    let state_path = PersistentState::state_file_path();
    let key_path = state_path.with_file_name("rustrict_state.key");
    if key_path.exists() {
        let existing = fs::read(&key_path)
            .map_err(|e| format!("cannot read key file: {}", e))
            .and_then(|encrypted| {
                dpapi_decrypt(&encrypted).map_err(|e| format!("DPAPI decryption failed: {}", e))
            })
            .and_then(|decrypted| {
                if decrypted.len() == 32 {
                    Ok(decrypted.to_vec())
                } else {
                    Err(format!(
                        "decrypted key is {} bytes, expected 32",
                        decrypted.len()
                    ))
                }
            });

        match existing {
            Ok(key) => return Ok(key),
            Err(reason) => {
                // An unusable key file is only fatal when signed state depends on it. With no
                // state file there is nothing to verify, so a fresh key may replace it.
                if state_path.exists() {
                    return Err(format!(
                        "Existing HMAC key file is present but unusable ({}). Stateful block restoration is unavailable in this session; persisted rules on disk are preserved untouched.",
                        reason
                    ));
                }
                eprintln!(
                    "[WARN] Discarding unusable HMAC key file ({}); no state file depends on it.",
                    reason
                );
            }
        }
    }

    // Generate fresh 32-byte key using CSPRNG
    let mut key = vec![0u8; 32];
    getrandom::getrandom(&mut key)
        .map_err(|e| format!("CSPRNG error generating HMAC key: {}", e))?;

    let encrypted = dpapi_encrypt(&key).map_err(|e| format!("DPAPI encryption failed: {}", e))?;
    if let Some(parent) = key_path.parent() {
        let _ = fs::create_dir_all(parent);
        #[cfg(windows)]
        crate::platform::ensure_secure_dacl(parent).map_err(|e| {
            format!(
                "Refusing to write HMAC key: cannot harden directory permissions: {}",
                e
            )
        })?;
    }
    crate::resilience::atomic_write_file(&key_path, &encrypted)
        .map_err(|e| format!("Failed to write HMAC key file: {}", e))?;
    #[cfg(windows)]
    crate::platform::ensure_secure_dacl(&key_path)
        .map_err(|e| format!("Refusing to keep HMAC key with insecure ACLs: {}", e))?;

    Ok(key)
}

/// Moves an unverifiable state file aside so it is preserved for inspection instead of being
/// deleted. Returns the quarantine path when the file was successfully moved.
fn backup_bad_file(path: &Path) -> Option<PathBuf> {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let bad_name = format!("rustrict_state.bad.{}.json", timestamp);
    let bad_path = path.with_file_name(&bad_name);
    let quarantined = if fs::rename(path, &bad_path).is_ok() {
        true
    } else if fs::copy(path, &bad_path).is_ok() {
        // Remove the original only after a successful copy.
        let _ = fs::remove_file(path);
        true
    } else {
        false
    };

    if quarantined {
        eprintln!(
            "[SECURITY] Quarantined rejected state file to '{}' (kept for inspection; delete it once reviewed).",
            bad_path.display()
        );
        Some(bad_path)
    } else {
        eprintln!(
            "[SECURITY] Could not quarantine rejected state file '{}'; it was left in place and is ignored for this session.",
            path.display()
        );
        None
    }
}

fn deserialize_direction_migrating<'de, D>(deserializer: D) -> Result<Direction, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct DirectionVisitor;

    impl<'de> serde::de::Visitor<'de> for DirectionVisitor {
        type Value = Direction;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a direction string or enum variant")
        }

        fn visit_str<E>(self, value: &str) -> Result<Direction, E>
        where
            E: serde::de::Error,
        {
            let lower = value.to_ascii_lowercase();
            if lower == "outgoing" || lower == "upload" {
                Ok(Direction::Outgoing)
            } else if lower == "incoming" || lower == "download" {
                Ok(Direction::Incoming)
            } else if lower == "both" || (lower.contains("upload") && lower.contains("download")) {
                Ok(Direction::Both)
            } else {
                match lower.as_str() {
                    "outgoing" => Ok(Direction::Outgoing),
                    "incoming" => Ok(Direction::Incoming),
                    _ => Ok(Direction::Both),
                }
            }
        }
    }

    deserializer.deserialize_any(DirectionVisitor)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistentBlockedHost {
    pub ip: Ipv4Addr,
    pub mac: String,
    pub name: String,
    #[serde(deserialize_with = "deserialize_direction_migrating")]
    pub direction: Direction,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistentState {
    pub blocked_hosts: Vec<PersistentBlockedHost>,
    pub scope: Option<ScopeManager>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedStateEnvelope {
    pub schema_version: u32,
    pub state: PersistentState,
    pub hmac: String,
}

impl PersistentState {
    pub fn state_file_path() -> PathBuf {
        crate::platform::get_state_file_path()
    }

    /// Lists quarantined state files (newest first) so rejected state can be inspected
    /// without guessing where it went.
    pub fn quarantined_state_files() -> Vec<PathBuf> {
        let Some(parent) = Self::state_file_path().parent().map(Path::to_path_buf) else {
            return Vec::new();
        };
        let Ok(entries) = fs::read_dir(parent) else {
            return Vec::new();
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.starts_with("rustrict_state.bad.") && name.ends_with(".json")
                    })
            })
            .collect();
        // Timestamped names have a fixed width, so a plain sort is chronological.
        files.sort();
        files.reverse();
        files
    }

    pub fn load() -> Self {
        let path = Self::state_file_path();
        if !path.exists() {
            return PersistentState::default();
        }

        let content = match fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[WARN] Failed to read state file: {}", e);
                return PersistentState::default();
            }
        };

        // 1. Try parsing signed state envelope
        if let Ok(envelope) = serde_json::from_str::<SignedStateEnvelope>(&content) {
            if envelope.schema_version >= 1 {
                let key = match get_or_create_hmac_key() {
                    Ok(k) => k,
                    Err(e) => {
                        eprintln!(
                            "[SECURITY] Unable to retrieve HMAC key via DPAPI: {}. State file preserved untouched; {} remembered block(s) cannot be restored in this session.",
                            e,
                            envelope.state.blocked_hosts.len()
                        );
                        return PersistentState::default();
                    }
                };
                let state_json = match serde_json::to_string(&envelope.state) {
                    Ok(s) => s,
                    Err(_) => {
                        let _ = backup_bad_file(&path);
                        return PersistentState::default();
                    }
                };
                if !verify_hmac(&key, state_json.as_bytes(), &envelope.hmac) {
                    eprintln!("[SECURITY] State file HMAC verification failed! File may be tampered or corrupted.");
                    let _ = backup_bad_file(&path);
                    return PersistentState::default();
                }
                return envelope.state;
            }
        }

        // Unauthenticated or unsigned files are rejected and quarantined (Defect 5 remediation)
        eprintln!("[SECURITY] State file lacks valid cryptographic signature or is corrupt. Quarantining file.");
        let _ = backup_bad_file(&path);
        PersistentState::default()
    }

    pub fn save(&self) -> Result<(), String> {
        let path = Self::state_file_path();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
            #[cfg(windows)]
            crate::platform::ensure_secure_dacl(parent).map_err(|e| {
                format!(
                    "Refusing to write state: cannot harden directory permissions: {}",
                    e
                )
            })?;
        }

        let key = get_or_create_hmac_key()?;
        let state_json =
            serde_json::to_string(self).map_err(|e| format!("Serialization error: {}", e))?;
        let hmac_hex = compute_hmac(&key, state_json.as_bytes());

        let envelope = SignedStateEnvelope {
            schema_version: 1,
            state: self.clone(),
            hmac: hmac_hex,
        };

        let envelope_json = serde_json::to_string_pretty(&envelope)
            .map_err(|e| format!("Envelope serialization error: {}", e))?;

        crate::resilience::atomic_write_file(&path, envelope_json.as_bytes()).map_err(|e| {
            format!(
                "Failed to atomically write state file {}: {}",
                path.display(),
                e
            )
        })?;

        // Best-effort ACL hardening on Windows. The state file is already persisted
        // atomically at this point, so a hardening failure is a security warning, not a
        // persistence failure. We do not lose persisted state because hardening refused.
        #[cfg(windows)]
        if let Err(e) = crate::platform::ensure_secure_dacl(&path) {
            eprintln!(
                "[WARN] State file written but ACL hardening failed: {}. File is persisted; review its permissions.",
                e
            );
        }

        Ok(())
    }

    pub fn add_blocked(&mut self, host: &Host, dir: Direction) -> Result<(), String> {
        let mac_str = host.mac.to_string();
        self.blocked_hosts.retain(|b| b.ip != host.ip);
        self.blocked_hosts.push(PersistentBlockedHost {
            ip: host.ip,
            mac: mac_str,
            name: host.name.clone(),
            direction: dir,
        });
        self.save()
    }

    pub fn remove_blocked(&mut self, ip: &Ipv4Addr) -> Result<(), String> {
        self.blocked_hosts.retain(|b| b.ip != *ip);
        self.save()
    }

    pub fn is_blocked(&self, ip: &Ipv4Addr) -> bool {
        self.blocked_hosts.iter().any(|b| b.ip == *ip)
    }

    pub fn get_direction(&self, ip: &Ipv4Addr) -> Direction {
        self.blocked_hosts
            .iter()
            .find(|b| b.ip == *ip)
            .map(|b| b.direction)
            .unwrap_or(Direction::Both)
    }
}

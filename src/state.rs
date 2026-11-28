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
        if let Ok(encrypted) = fs::read(&key_path) {
            if let Ok(decrypted) = dpapi_decrypt(&encrypted) {
                if decrypted.len() == 32 {
                    return Ok(decrypted.to_vec());
                }
            }
        }
        if state_path.exists() {
            return Err("Existing state HMAC key exists but could not be decrypted via DPAPI. Refusing to overwrite to prevent state invalidation.".to_string());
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
        let _ = crate::platform::ensure_secure_dacl(parent);
    }
    crate::resilience::atomic_write_file(&key_path, &encrypted)
        .map_err(|e| format!("Failed to write HMAC key file: {}", e))?;
    #[cfg(windows)]
    let _ = crate::platform::ensure_secure_dacl(&key_path);

    Ok(key)
}

fn backup_bad_file(path: &Path) {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let bad_name = format!("rustrict_state.bad.{}.json", timestamp);
    let bad_path = path.with_file_name(&bad_name);
    if fs::rename(path, &bad_path).is_err() {
        // Fallback to copy then remove only if copy was successful
        if fs::copy(path, &bad_path).is_ok() {
            let _ = fs::remove_file(path);
        }
    }
    eprintln!(
        "[SECURITY] Quarantined corrupted state file to '{}'",
        bad_path.display()
    );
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
                            "[SECURITY] Unable to retrieve HMAC key via DPAPI: {}. State file preserved untouched.",
                            e
                        );
                        return PersistentState::default();
                    }
                };
                let state_json = match serde_json::to_string(&envelope.state) {
                    Ok(s) => s,
                    Err(_) => {
                        backup_bad_file(&path);
                        return PersistentState::default();
                    }
                };
                if !verify_hmac(&key, state_json.as_bytes(), &envelope.hmac) {
                    eprintln!("[SECURITY] State file HMAC verification failed! File may be tampered or corrupted.");
                    backup_bad_file(&path);
                    return PersistentState::default();
                }
                return envelope.state;
            }
        }

        // Unauthenticated or unsigned files are rejected and quarantined (Defect 5 remediation)
        eprintln!("[SECURITY] State file lacks valid cryptographic signature or is corrupt. Quarantining file.");
        backup_bad_file(&path);
        PersistentState::default()
    }

    pub fn save(&self) -> Result<(), String> {
        let path = Self::state_file_path();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
            #[cfg(windows)]
            let _ = crate::platform::ensure_secure_dacl(parent);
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

        #[cfg(windows)]
        let _ = crate::platform::ensure_secure_dacl(&path);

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

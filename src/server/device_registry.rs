use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredDeviceRecord {
    device_id: String,
    display_name: String,
    token_hash_hex: String,
    enrolled_at_ms: u64,
    last_seen_ms: Option<u64>,
    revoked: bool,
    rotation_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledDeviceView {
    pub device_id: String,
    pub display_name: String,
    pub enrolled_at_ms: u64,
    pub last_seen_ms: Option<u64>,
    pub revoked: bool,
    pub rotation_count: u32,
}

impl From<&StoredDeviceRecord> for EnrolledDeviceView {
    fn from(r: &StoredDeviceRecord) -> Self {
        Self {
            device_id: r.device_id.clone(),
            display_name: r.display_name.clone(),
            enrolled_at_ms: r.enrolled_at_ms,
            last_seen_ms: r.last_seen_ms,
            revoked: r.revoked,
            rotation_count: r.rotation_count,
        }
    }
}

pub struct DeviceRegistry {
    records: RwLock<HashMap<String, StoredDeviceRecord>>,
    persistence_path: Option<PathBuf>,
}

impl Default for DeviceRegistry {
    fn default() -> Self {
        Self::new(None)
    }
}

impl DeviceRegistry {
    pub fn new(persistence_path: Option<PathBuf>) -> Self {
        let mut initial = HashMap::new();
        if let Some(ref path) = persistence_path {
            if let Ok(raw) = std::fs::read_to_string(path) {
                if let Ok(list) = serde_json::from_str::<Vec<StoredDeviceRecord>>(&raw) {
                    for rec in list {
                        initial.insert(rec.device_id.clone(), rec);
                    }
                }
            }
        }
        Self {
            records: RwLock::new(initial),
            persistence_path,
        }
    }

    pub fn enroll(
        &self,
        device_id: String,
        display_name: String,
    ) -> Result<(EnrolledDeviceView, String), String> {
        let clean_id = device_id.trim().to_string();
        if clean_id.is_empty() || clean_id.len() > 128 {
            return Err("device_id must be 1..=128 characters".into());
        }
        let raw_token = generate_device_token();
        let token_hash_hex = hash_token_hex(&raw_token);
        let now = now_ms();

        let rec = StoredDeviceRecord {
            device_id: clean_id.clone(),
            display_name: if display_name.trim().is_empty() {
                clean_id.clone()
            } else {
                display_name.trim().to_string()
            },
            token_hash_hex,
            enrolled_at_ms: now,
            last_seen_ms: None,
            revoked: false,
            rotation_count: 0,
        };
        let view = EnrolledDeviceView::from(&rec);

        {
            let mut guard = self.records.write();
            guard.insert(clean_id, rec);
            self.persist_locked(&guard)?;
        }
        Ok((view, raw_token))
    }

    pub fn rotate(&self, device_id: &str) -> Result<(EnrolledDeviceView, String), String> {
        let raw_token = generate_device_token();
        let token_hash_hex = hash_token_hex(&raw_token);
        let mut guard = self.records.write();
        let rec = guard
            .get_mut(device_id)
            .ok_or_else(|| format!("Device '{}' not found", device_id))?;
        rec.token_hash_hex = token_hash_hex;
        rec.revoked = false;
        rec.rotation_count = rec.rotation_count.saturating_add(1);
        let view = EnrolledDeviceView::from(&*rec);
        self.persist_locked(&guard)?;
        Ok((view, raw_token))
    }

    pub fn revoke(&self, device_id: &str) -> Result<EnrolledDeviceView, String> {
        let mut guard = self.records.write();
        let rec = guard
            .get_mut(device_id)
            .ok_or_else(|| format!("Device '{}' not found", device_id))?;
        rec.revoked = true;
        let view = EnrolledDeviceView::from(&*rec);
        self.persist_locked(&guard)?;
        Ok(view)
    }

    pub fn remove(&self, device_id: &str) -> Result<(), String> {
        let mut guard = self.records.write();
        if guard.remove(device_id).is_none() {
            return Err(format!("Device '{}' not found", device_id));
        }
        self.persist_locked(&guard)
    }

    pub fn authenticate(&self, device_id: &str, raw_token: &str) -> bool {
        let candidate_hash = hash_token_hex(raw_token);
        let mut guard = self.records.write();
        let Some(rec) = guard.get_mut(device_id) else {
            return false;
        };
        if rec.revoked {
            return false;
        }
        let expected = rec.token_hash_hex.as_bytes();
        let actual = candidate_hash.as_bytes();
        let ok: bool = expected.len() == actual.len() && expected.ct_eq(actual).into();
        if ok {
            rec.last_seen_ms = Some(now_ms());
        }
        ok
    }

    pub fn list(&self) -> Vec<EnrolledDeviceView> {
        let guard = self.records.read();
        let mut out: Vec<EnrolledDeviceView> =
            guard.values().map(EnrolledDeviceView::from).collect();
        out.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        out
    }

    fn persist_locked(&self, guard: &HashMap<String, StoredDeviceRecord>) -> Result<(), String> {
        let Some(ref path) = self.persistence_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let list: Vec<&StoredDeviceRecord> = guard.values().collect();
        let json = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        Ok(())
    }
}

fn generate_device_token() -> String {
    let mut bytes = [0u8; 32];
    let _ = getrandom::getrandom(&mut bytes);
    let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    format!("rst_dev_{}", hex)
}

fn hash_token_hex(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    digest.iter().map(|b| format!("{:02x}", b)).collect()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

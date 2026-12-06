use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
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

pub fn default_device_registry_path() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var("LOCALAPPDATA")
            .or_else(|_| std::env::var("ProgramData"))
            .unwrap_or_else(|_| "C:\\ProgramData".into());
        PathBuf::from(base)
            .join("Rustrict")
            .join("enrolled_devices.json")
    } else {
        PathBuf::from("/etc/rustrict/enrolled_devices.json")
    }
}

pub trait RegistryBackend: Send + Sync {
    fn persist_json(&self, json: &str) -> Result<(), String>;
    fn path(&self) -> Option<&Path>;
}

struct FileRegistryBackend {
    persistence_path: Option<PathBuf>,
}

impl RegistryBackend for FileRegistryBackend {
    fn persist_json(&self, json: &str) -> Result<(), String> {
        let Some(ref path) = self.persistence_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            #[cfg(windows)]
            restrict_windows_acl(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })?;
        #[cfg(windows)]
        if let Err(e) = restrict_windows_acl(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })?;
        #[cfg(windows)]
        restrict_windows_acl(path)?;
        Ok(())
    }

    fn path(&self) -> Option<&Path> {
        self.persistence_path.as_deref()
    }
}

pub struct DeviceRegistry {
    records: RwLock<HashMap<String, StoredDeviceRecord>>,
    backend: Arc<dyn RegistryBackend>,
}

impl Default for DeviceRegistry {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl DeviceRegistry {
    /// Creates an isolated in-memory `DeviceRegistry` (for unit tests only; never used for persistent production state).
    pub fn in_memory() -> Self {
        Self {
            records: RwLock::new(HashMap::new()),
            backend: Arc::new(FileRegistryBackend {
                persistence_path: None,
            }),
        }
    }

    /// Creates a `DeviceRegistry` backed by a custom `RegistryBackend` (for deterministic failure-injection tests).
    pub fn with_backend(backend: Arc<dyn RegistryBackend>) -> Self {
        Self {
            records: RwLock::new(HashMap::new()),
            backend,
        }
    }

    /// Opens a persistent `DeviceRegistry` and fails closed if an existing registry
    /// file is corrupted or unreadable (never silently replacing it with an empty registry).
    pub fn open_strict(persistence_path: PathBuf) -> Result<Self, String> {
        let mut initial = HashMap::new();
        // Clean up any leftover temp file from an interrupted write when primary exists.
        let tmp_path = persistence_path.with_extension("json.tmp");
        if tmp_path.exists() && persistence_path.exists() {
            let _ = std::fs::remove_file(&tmp_path);
        }

        if persistence_path.exists() {
            let raw = std::fs::read_to_string(&persistence_path).map_err(|e| {
                format!(
                    "Failed to read device registry '{}': {}",
                    persistence_path.display(),
                    e
                )
            })?;
            if !raw.trim().is_empty() {
                let list: Vec<StoredDeviceRecord> = serde_json::from_str(&raw).map_err(|e| {
                    format!(
                        "Device registry '{}' is corrupted (refusing to start with empty state): {}",
                        persistence_path.display(),
                        e
                    )
                })?;
                for rec in list {
                    initial.insert(rec.device_id.clone(), rec);
                }
            }
        }
        Ok(Self {
            records: RwLock::new(initial),
            backend: Arc::new(FileRegistryBackend {
                persistence_path: Some(persistence_path),
            }),
        })
    }

    pub fn persistence_path(&self) -> Option<&Path> {
        self.backend.path()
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
        let raw_token = generate_device_token()?;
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

        let mut guard = self.records.write();
        let mut staged = guard.clone();
        staged.insert(clean_id, rec);
        self.persist_map(&staged)?;
        *guard = staged;
        Ok((view, raw_token))
    }

    pub fn rotate(&self, device_id: &str) -> Result<(EnrolledDeviceView, String), String> {
        let raw_token = generate_device_token()?;
        let token_hash_hex = hash_token_hex(&raw_token);
        let mut guard = self.records.write();
        let mut staged = guard.clone();
        let rec = staged
            .get_mut(device_id)
            .ok_or_else(|| format!("Device '{}' not found", device_id))?;
        rec.token_hash_hex = token_hash_hex;
        rec.revoked = false;
        rec.rotation_count = rec.rotation_count.saturating_add(1);
        let view = EnrolledDeviceView::from(&*rec);
        self.persist_map(&staged)?;
        *guard = staged;
        Ok((view, raw_token))
    }

    pub fn revoke(&self, device_id: &str) -> Result<EnrolledDeviceView, String> {
        let mut guard = self.records.write();
        let mut staged = guard.clone();
        let rec = staged
            .get_mut(device_id)
            .ok_or_else(|| format!("Device '{}' not found", device_id))?;
        rec.revoked = true;
        let view = EnrolledDeviceView::from(&*rec);
        self.persist_map(&staged)?;
        *guard = staged;
        Ok(view)
    }

    pub fn remove(&self, device_id: &str) -> Result<(), String> {
        let mut guard = self.records.write();
        let mut staged = guard.clone();
        if staged.remove(device_id).is_none() {
            return Err(format!("Device '{}' not found", device_id));
        }
        self.persist_map(&staged)?;
        *guard = staged;
        Ok(())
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

    fn persist_map(&self, map: &HashMap<String, StoredDeviceRecord>) -> Result<(), String> {
        let mut list: Vec<&StoredDeviceRecord> = map.values().collect();
        list.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        let json = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
        self.backend.persist_json(&json)
    }
}

/// Applies a restrictive SDDL ACL (`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<current_user_sid>)`)
/// using native Win32 security APIs so only SYSTEM, Administrators, and the current user have access.
#[cfg(windows)]
pub fn restrict_windows_acl(path: &Path) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }
    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    let mut token: *mut c_void = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err("OpenProcessToken failed when applying restrictive ACL".into());
    }

    let mut needed = 0u32;
    unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    if needed == 0 {
        unsafe {
            CloseHandle(token);
        }
        return Err("GetTokenInformation size query failed".into());
    }

    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        )
    };
    unsafe {
        CloseHandle(token);
    }
    if ok == 0 {
        return Err("GetTokenInformation failed when resolving current user SID".into());
    }

    let token_user = unsafe { &*(buf.as_ptr() as *const TokenUser) };
    let mut sid_str_ptr: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(token_user.user.sid, &mut sid_str_ptr) } == 0
        || sid_str_ptr.is_null()
    {
        return Err("ConvertSidToStringSidW failed".into());
    }

    let sid_string = unsafe {
        let mut len = 0usize;
        while *sid_str_ptr.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str_ptr, len));
        LocalFree(sid_str_ptr as *mut c_void);
        s
    };

    let sddl = format!(
        "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;{})",
        sid_string
    );
    let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut sd: *mut c_void = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    } == 0
        || sd.is_null()
    {
        return Err("ConvertStringSecurityDescriptorToSecurityDescriptorW failed".into());
    }

    let mut dacl_present = 0i32;
    let mut dacl_defaulted = 0i32;
    let mut p_dacl: *mut c_void = std::ptr::null_mut();
    let got_dacl = unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut p_dacl, &mut dacl_defaulted)
    };
    if got_dacl == 0 || dacl_present == 0 || p_dacl.is_null() {
        unsafe {
            LocalFree(sd);
        }
        return Err("GetSecurityDescriptorDacl failed".into());
    }

    let path_wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path_wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            p_dacl,
            std::ptr::null_mut(),
        )
    };
    unsafe {
        LocalFree(sd);
    }
    if rc != 0 {
        return Err(format!(
            "SetNamedSecurityInfoW failed on '{}' with Win32 code {}",
            path.display(),
            rc
        ));
    }
    Ok(())
}

fn generate_device_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| format!("CSPRNG token failure: {}", e))?;
    let hex: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    Ok(format!("rst_dev_{}", hex))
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

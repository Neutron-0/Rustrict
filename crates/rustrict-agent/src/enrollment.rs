use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use zeroize::ZeroizeOnDrop;

#[derive(Clone, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct DeviceCredentials {
    #[zeroize(skip)]
    pub device_id: String,
    pub device_token: String,
}

impl std::fmt::Debug for DeviceCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceCredentials")
            .field("device_id", &self.device_id)
            .field("device_token", &"<redacted>")
            .finish()
    }
}

pub fn default_credentials_path() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var("LOCALAPPDATA")
            .or_else(|_| std::env::var("ProgramData"))
            .unwrap_or_else(|_| "C:\\ProgramData".into());
        PathBuf::from(base)
            .join("RustrictAgent")
            .join("device_credentials.bin")
    } else {
        PathBuf::from("/etc/rustrict/device_credentials.bin")
    }
}

/// Saves per-device credentials using Windows DPAPI (`CryptProtectData`) and native Win32 ACLs.
pub fn save_credentials(path: &PathBuf, creds: &DeviceCredentials) -> Result<(), String> {
    let json = zeroize::Zeroizing::new(serde_json::to_vec(creds).map_err(|e| e.to_string())?);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        #[cfg(windows)]
        restrict_windows_acl(parent)?;
    }
    #[cfg(windows)]
    let bytes = dpapi_protect(&json)?;
    #[cfg(not(windows))]
    let bytes = json.as_slice();

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_path = path.with_extension(format!("tmp.{}.{}", std::process::id(), nanos));

    if let Err(e) = std::fs::write(&tmp_path, bytes) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Failed to write temporary credential file: {}", e));
    }

    #[cfg(windows)]
    if let Err(e) = restrict_windows_acl(&tmp_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
        {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("Failed to set 0600 permissions: {}", e));
        }
    }

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to atomically install credential file: {}",
            e
        ));
    }
    Ok(())
}

/// Loads per-device credentials protected with Windows DPAPI (`CryptUnprotectData`).
pub fn load_credentials(path: &PathBuf) -> Result<DeviceCredentials, String> {
    let raw = std::fs::read(path).map_err(|e| e.to_string())?;
    #[cfg(windows)]
    let plain = zeroize::Zeroizing::new(dpapi_unprotect(&raw)?);
    #[cfg(not(windows))]
    let plain = zeroize::Zeroizing::new(raw);

    serde_json::from_slice(&plain).map_err(|e| e.to_string())
}

#[cfg(windows)]
pub fn restrict_windows_acl(path: &std::path::Path) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, TokenUser, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return Err(format!(
            "OpenProcessToken failed with Win32 error {}",
            unsafe { GetLastError() }
        ));
    }

    let mut needed: u32 = 0;
    unsafe {
        windows_sys::Win32::Security::GetTokenInformation(
            token,
            TokenUser,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    if needed == 0 {
        let err = unsafe { GetLastError() };
        unsafe { CloseHandle(token) };
        return Err(format!(
            "GetTokenInformation size query failed with Win32 error {}",
            err
        ));
    }

    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        windows_sys::Win32::Security::GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        )
    };
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err(format!(
            "GetTokenInformation(TokenUser) failed with Win32 error {}",
            unsafe { GetLastError() }
        ));
    }

    let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut sid_wstr: *mut u16 = std::ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wstr) };
    if ok == 0 || sid_wstr.is_null() {
        return Err(format!(
            "ConvertSidToStringSidW failed with Win32 error {}",
            unsafe { GetLastError() }
        ));
    }

    let sid_str = unsafe {
        let mut len = 0usize;
        while *sid_wstr.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_wstr, len));
        LocalFree(sid_wstr as HLOCAL);
        s
    };

    // Protected DACL: grant Full Control only to SYSTEM (SY), Built-in Administrators (BA), and current user SID.
    let sddl = format!(
        "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;{})",
        sid_str
    );
    let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed with Win32 error {}",
            unsafe { GetLastError() }
        ));
    }

    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut dacl = std::ptr::null_mut();
    let ok =
        unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) };
    if ok == 0 || dacl_present == 0 || dacl.is_null() {
        let err = unsafe { GetLastError() };
        unsafe { LocalFree(sd as HLOCAL) };
        return Err(format!(
            "GetSecurityDescriptorDacl failed with Win32 error {}",
            err
        ));
    }

    let mut path_wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    path_wide.push(0);
    let status = unsafe {
        SetNamedSecurityInfoW(
            path_wide.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        )
    };
    unsafe { LocalFree(sd as HLOCAL) };
    if status != ERROR_SUCCESS {
        return Err(format!(
            "SetNamedSecurityInfoW({}) failed with Win32 error {}",
            path.display(),
            status
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, String> {
    use std::ffi::c_void;
    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }
    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    let in_blob = DataBlob {
        cb_data: data.len() as u32,
        pb_data: data.as_ptr() as *mut u8,
    };
    let mut out_blob = DataBlob {
        cb_data: 0,
        pb_data: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0x01, // CRYPTPROTECT_UI_FORBIDDEN
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pb_data.is_null() {
        return Err("CryptProtectData failed".into());
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) };
    let out = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pb_data as *mut c_void);
    }
    Ok(out)
}

#[cfg(windows)]
fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
    use std::ffi::c_void;
    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }
    #[link(name = "crypt32")]
    extern "system" {
        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    let in_blob = DataBlob {
        cb_data: data.len() as u32,
        pb_data: data.as_ptr() as *mut u8,
    };
    let mut out_blob = DataBlob {
        cb_data: 0,
        pb_data: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0x01,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pb_data.is_null() {
        return Err("CryptUnprotectData failed".into());
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) };
    let out = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pb_data as *mut c_void);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_save_and_load_roundtrip_and_tamper_fails_closed() {
        let dir =
            std::env::temp_dir().join(format!("rustrict-agent-enroll-test-{}", std::process::id()));
        let path = dir.join("device_credentials.bin");
        let creds = DeviceCredentials {
            device_id: "dev-test-1".to_string(),
            device_token: "tok-secret-value-123".to_string(),
        };
        save_credentials(&path, &creds).expect("save_credentials should succeed");
        let raw = std::fs::read(&path).expect("credential file should exist");
        #[cfg(windows)]
        {
            // Must be DPAPI-encrypted on Windows, never plaintext JSON.
            let raw_str = String::from_utf8_lossy(&raw);
            assert!(!raw_str.contains("tok-secret-value-123"));
        }

        let loaded = load_credentials(&path).expect("load_credentials should succeed");
        assert_eq!(loaded.device_id, "dev-test-1");
        assert_eq!(loaded.device_token, "tok-secret-value-123");

        // Tamper with ciphertext -> must fail closed.
        let mut tampered = raw;
        if let Some(b) = tampered.last_mut() {
            *b ^= 0xff;
        }
        std::fs::write(&path, tampered).unwrap();
        assert!(load_credentials(&path).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}

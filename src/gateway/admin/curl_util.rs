//! Safe native curl execution and temporary payload helpers for Windows.
//!
//! Provides execution of native `curl.exe` without leaking credentials
//! on the command line, using protected stdin pipes for authentication configuration
//! and isolated temporary files with best-effort sanitization and immediate RAII cleanup on drop.

use crate::gateway::admin::plan::AdminError;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Locate native `curl.exe` safely on Windows, strictly checking System32 to prevent DLL/binary planting.
pub fn find_curl() -> Result<PathBuf, AdminError> {
    #[cfg(windows)]
    {
        if let Ok(sysroot) = std::env::var("SystemRoot") {
            let candidate = PathBuf::from(sysroot).join(r"System32\curl.exe");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        let default_sys32 = PathBuf::from(r"C:\Windows\System32\curl.exe");
        if default_sys32.is_file() {
            return Ok(default_sys32);
        }
    }

    #[cfg(not(windows))]
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            let candidate = Path::new(dir.trim()).join("curl");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    Err(AdminError::CommunicationError(
        "Native HTTPS client (curl) not found in System32.".into(),
    ))
}

/// Escapes a string value for safe insertion into a curl configuration file (`--config -`).
/// Rejects newline, carriage return, null, and ASCII control characters to prevent option injection.
/// Escapes backslashes and double quotes.
pub fn escape_curl_config_value(val: &str) -> Result<String, AdminError> {
    for ch in val.chars() {
        if ch == '\r' || ch == '\n' || ch == '\0' || (ch < ' ' && ch != '\t') {
            return Err(AdminError::SecurityViolation(format!(
                "Invalid control character ({:?}) in curl configuration value",
                ch
            )));
        }
    }
    let mut escaped = String::with_capacity(val.len() + 8);
    for ch in val.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            other => escaped.push(other),
        }
    }
    Ok(escaped)
}

/// Validates that an administrative endpoint strictly uses secure HTTPS transport.
/// Only permits insecure `http://` if `allow_insecure_localhost` is true and the host is loopback.
pub fn validate_endpoint_security(
    url: &str,
    allow_insecure_localhost: bool,
) -> Result<(), AdminError> {
    if url.starts_with("https://") {
        return Ok(());
    }
    if url.starts_with("http://") {
        if allow_insecure_localhost {
            let without_proto = url.strip_prefix("http://").unwrap_or("");
            let host_part = if let Some(rest) = without_proto.strip_prefix('[') {
                if let Some(end_bracket) = rest.find(']') {
                    let after = &rest[end_bracket + 1..];
                    if after.is_empty()
                        || after.starts_with(':')
                        || after.starts_with('/')
                        || after.starts_with('?')
                    {
                        &without_proto[..end_bracket + 2]
                    } else {
                        ""
                    }
                } else {
                    ""
                }
            } else {
                without_proto
                    .split(&['/', ':', '?'][..])
                    .next()
                    .unwrap_or("")
            };
            if host_part.eq_ignore_ascii_case("127.0.0.1")
                || host_part.eq_ignore_ascii_case("localhost")
                || host_part.eq_ignore_ascii_case("[::1]")
            {
                return Ok(());
            }
        }
        return Err(AdminError::SecurityViolation(format!(
            "Insecure HTTP endpoint '{}' rejected: administrative router operations strictly require HTTPS transport",
            url
        )));
    }
    Err(AdminError::SecurityViolation(format!(
        "Unsupported URL scheme in endpoint '{}': administrative router operations require HTTPS",
        url
    )))
}

/// RAII guard for temporary request payload files.
/// Guarantees immediate cleanup upon Drop regardless of success, failure, or timeout.
pub struct AutoCleanFile {
    path: PathBuf,
}

impl AutoCleanFile {
    /// Creates a temporary file in `%TEMP%` with an exclusive create flag and restrictive permissions.
    pub fn create(prefix: &str, suffix: &str, content: &[u8]) -> Result<Self, AdminError> {
        let temp_dir = std::env::temp_dir();
        let pid = std::process::id();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let count = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let filename = format!("{}_{}_{}_{}{}", prefix, pid, timestamp, count, suffix);
        let path = temp_dir.join(filename);

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| {
                AdminError::CommunicationError(format!(
                    "Failed to create secure temporary payload file: {}",
                    e
                ))
            })?;

        file.write_all(content).map_err(|e| {
            AdminError::CommunicationError(format!(
                "Failed to write payload to temporary file: {}",
                e
            ))
        })?;
        file.flush().map_err(|e| {
            AdminError::CommunicationError(format!("Failed to flush temporary payload file: {}", e))
        })?;
        drop(file);

        #[cfg(windows)]
        crate::platform::ensure_secure_dacl(&path).map_err(|e| {
            AdminError::CommunicationError(format!(
                "Temporary payload written but ACL hardening failed: {}",
                e
            ))
        })?;

        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for AutoCleanFile {
    fn drop(&mut self) {
        // Best-effort in-place overwrite before removal to reduce plaintext remnants
        // in unallocated filesystem sectors. Note: this does NOT guarantee cryptographic
        // erasure on wear-leveling SSDs, copy-on-write filesystems, or storage snapshots.
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&self.path) {
            if let Ok(meta) = f.metadata() {
                let len = meta.len() as usize;
                if len > 0 {
                    let zeroes = vec![0u8; len.min(65536)];
                    let mut remaining = len;
                    while remaining > 0 {
                        let to_write = remaining.min(zeroes.len());
                        if f.write_all(&zeroes[..to_write]).is_err() {
                            break;
                        }
                        remaining -= to_write;
                    }
                    let _ = f.flush();
                }
            }
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Maximum permitted stdout/stderr retained buffer size for router administrative subprocesses (2 MiB).
pub const MAX_SUBPROCESS_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

/// Drains an arbitrary Read stream into a bounded buffer, continuing to drain into a discard buffer upon reaching max_bytes.
pub fn read_bounded_pipe<R: std::io::Read>(mut reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let mut retained = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated = false;

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if retained.len() < max_bytes {
                    let to_take = n.min(max_bytes - retained.len());
                    retained.extend_from_slice(&chunk[..to_take]);
                    if to_take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    (retained, truncated)
}

/// Bounded output from a child process execution.
#[derive(Debug, Clone)]
pub struct BoundedChildOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub exit_code: i32,
}

/// Waits for a child process to terminate within a timeout, draining stdout and stderr through background
/// reader threads with bounded memory buffers.
pub fn wait_child_bounded(
    mut child: std::process::Child,
    max_output_bytes: usize,
    timeout: std::time::Duration,
    operation_desc: &str,
) -> Result<BoundedChildOutput, AdminError> {
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = std::thread::spawn(move || {
        if let Some(pipe) = stdout_pipe {
            read_bounded_pipe(pipe, max_output_bytes)
        } else {
            (Vec::new(), false)
        }
    });

    let stderr_handle = std::thread::spawn(move || {
        if let Some(pipe) = stderr_pipe {
            read_bounded_pipe(pipe, max_output_bytes)
        } else {
            (Vec::new(), false)
        }
    });

    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(AdminError::Timeout(format!(
                        "Operation '{}' timed out after {:.1}s",
                        operation_desc,
                        timeout.as_secs_f64()
                    )));
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(AdminError::CommunicationError(format!(
                    "Error monitoring process for '{}': {}",
                    operation_desc, e
                )));
            }
        }
    };

    let (stdout, stdout_truncated) = stdout_handle.join().unwrap_or_default();
    let (stderr, stderr_truncated) = stderr_handle.join().unwrap_or_default();
    let exit_code = status.code().unwrap_or(-1);

    Ok(BoundedChildOutput {
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        exit_code,
    })
}

/// Executes an administrative operation closure with explicit operation-aware retry semantics.
/// `StateChanging` and `Unknown` operations are strictly single-attempt (zero automatic retries).
/// `ReadOnly` operations may execute up to 2 attempts using fresh process invocations
/// to ensure complete buffer isolation and avoid piped stdout corruption.
pub fn execute_with_operation_retry<F, T>(
    semantics: crate::gateway::admin::plan::OperationSemantics,
    desc: &str,
    mut execute_attempt: F,
) -> Result<T, AdminError>
where
    F: FnMut(usize) -> Result<T, AdminError>,
{
    let max_attempts = semantics.max_attempts();
    let mut last_err = None;

    for attempt in 1..=max_attempts {
        match execute_attempt(attempt) {
            Ok(val) => return Ok(val),
            Err(e) => {
                if !semantics.allows_retry() {
                    return Err(e);
                }
                match &e {
                    AdminError::CommunicationError(_) | AdminError::Timeout(_) => {
                        last_err = Some(e);
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    _ => return Err(e),
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        AdminError::CommunicationError(format!(
            "Operation '{}' failed after {} attempts",
            desc, max_attempts
        ))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_curl_resolves_existing_executable() {
        let curl = find_curl();
        assert!(
            curl.is_ok(),
            "find_curl must succeed on Windows: {:?}",
            curl.err()
        );
        let path = curl.unwrap();
        assert!(path.exists(), "Resolved curl path must exist: {:?}", path);
    }

    #[test]
    fn test_auto_clean_file_lifecycle() {
        let payload = b"<test>payload</test>";
        let file_path;
        {
            let guard = AutoCleanFile::create("test_rustrict_guard", ".tmp", payload)
                .expect("Failed to create AutoCleanFile");
            file_path = guard.path().to_path_buf();
            assert!(
                file_path.exists(),
                "Temporary file must exist during guard lifetime"
            );
            let read_back = std::fs::read(&file_path).expect("Failed to read temp file");
            assert_eq!(read_back, payload);
        }
        assert!(
            !file_path.exists(),
            "Temporary file must be deleted upon Drop"
        );
    }

    #[test]
    fn test_read_bounded_pipe_within_limit() {
        let data = b"Hello, router administrative interface!";
        let cursor = std::io::Cursor::new(data);
        let (retained, truncated) = read_bounded_pipe(cursor, 1024);
        assert_eq!(retained, data);
        assert!(!truncated);
    }

    #[test]
    fn test_read_bounded_pipe_exceeding_limit() {
        let data = vec![b'X'; 50 * 1024]; // 50 KiB
        let cursor = std::io::Cursor::new(&data);
        let (retained, truncated) = read_bounded_pipe(cursor, 10 * 1024); // 10 KiB cap
        assert_eq!(retained.len(), 10 * 1024);
        assert!(truncated);
    }

    #[test]
    fn test_escape_curl_config_value_sanitizes_correctly() {
        assert_eq!(
            escape_curl_config_value(r#"hello "world" \ test"#).unwrap(),
            r#"hello \"world\" \\ test"#
        );
        assert!(escape_curl_config_value("evil\ninjection").is_err());
        assert!(escape_curl_config_value("evil\rinjection").is_err());
        assert!(escape_curl_config_value("evil\0injection").is_err());
        assert!(escape_curl_config_value("evil\x1binjection").is_err());
    }

    #[test]
    fn test_validate_endpoint_security_rules() {
        assert!(validate_endpoint_security("https://192.168.1.1:443", false).is_ok());
        assert!(validate_endpoint_security("http://127.0.0.1:8080", true).is_ok());
        assert!(validate_endpoint_security("http://localhost:8080", true).is_ok());
        assert!(validate_endpoint_security("http://[::1]:8080/ubus", true).is_ok());
        assert!(validate_endpoint_security("http://[::1]/ubus", true).is_ok());
        assert!(validate_endpoint_security("http://[::1].evil.com:8080", true).is_err());
        assert!(validate_endpoint_security("http://192.168.1.1:80", true).is_err());
        assert!(validate_endpoint_security("http://192.168.1.1:80", false).is_err());
        assert!(validate_endpoint_security("ftp://192.168.1.1:21", false).is_err());
    }
}

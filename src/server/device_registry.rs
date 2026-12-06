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

/// Resolves the per-machine persistent `DeviceRegistry` path.
///
/// Precedence:
/// 1. `RUSTRICT_DEVICE_REGISTRY_PATH` explicit override (controlled deployments/tests).
/// 2. Windows: `%ProgramData%\Rustrict\enrolled_devices.json` (fails closed if `ProgramData` is unset).
/// 3. Non-Windows: `/etc/rustrict/enrolled_devices.json`.
pub fn resolve_device_registry_path() -> Result<PathBuf, String> {
    resolve_device_registry_path_with(|k| std::env::var(k).ok())
}

pub fn resolve_device_registry_path_with<F>(get_env: F) -> Result<PathBuf, String>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(override_path) = get_env("RUSTRICT_DEVICE_REGISTRY_PATH") {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if cfg!(windows) {
        let base = get_env("ProgramData")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "ProgramData environment variable is unset; set ProgramData or RUSTRICT_DEVICE_REGISTRY_PATH explicitly".to_string()
            })?;
        Ok(PathBuf::from(base)
            .join("Rustrict")
            .join("enrolled_devices.json"))
    } else {
        Ok(PathBuf::from("/etc/rustrict/enrolled_devices.json"))
    }
}

pub fn legacy_localappdata_registry_path() -> Option<PathBuf> {
    legacy_localappdata_registry_path_with(|k| std::env::var(k).ok())
}

pub fn legacy_localappdata_registry_path_with<F>(get_env: F) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<String>,
{
    if !cfg!(windows) {
        return None;
    }
    let base = get_env("LOCALAPPDATA")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    Some(
        PathBuf::from(base)
            .join("Rustrict")
            .join("enrolled_devices.json"),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistError {
    pub message: String,
    pub consistency_compromised: bool,
}

impl PersistError {
    pub fn clean(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            consistency_compromised: false,
        }
    }

    pub fn poisoned(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            consistency_compromised: true,
        }
    }
}

impl std::fmt::Display for PersistError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub trait RegistryBackend: Send + Sync {
    fn persist_json(&self, json: &str) -> Result<(), PersistError>;
    fn path(&self) -> Option<&Path>;
}

/// Low-level filesystem & security operations used by `FileRegistryBackend`.
/// Injectable for deterministic stage-by-stage persistence failure testing.
pub trait PersistenceOps: Send + Sync {
    fn ensure_dir(&self, dir: &Path) -> Result<(), String>;
    fn apply_dir_acl(&self, dir: &Path) -> Result<(), String>;
    fn write_temp(&self, tmp: &Path, json: &str) -> Result<(), String>;
    fn sync_temp(&self, tmp: &Path) -> Result<(), String>;
    fn apply_temp_acl(&self, tmp: &Path) -> Result<(), String>;
    fn verify_temp_acl(&self, tmp: &Path) -> Result<(), String>;
    fn backup_existing(&self, target: &Path, backup: &Path) -> Result<bool, String>;
    fn atomic_replace(&self, tmp: &Path, target: &Path) -> Result<(), String>;
    fn sync_parent_dir(&self, target: &Path) -> Result<(), String>;
    fn verify_final_acl(&self, target: &Path) -> Result<(), String>;
    fn restore_backup(&self, backup: &Path, target: &Path) -> Result<(), String>;
    fn remove_file(&self, path: &Path) -> Result<(), String>;
}

/// Low-level filesystem & security operations used by `DeviceRegistry` startup recovery.
/// Injectable for deterministic recovery failure-injection testing.
pub trait RecoveryOps: Send + Sync {
    fn validate_primary(&self, path: &Path) -> Result<(), String>;
    fn validate_backup(&self, backup: &Path) -> Result<(), String>;
    fn stage_copy(&self, backup: &Path, staged: &Path) -> Result<(), String>;
    fn sync_staged(&self, staged: &Path) -> Result<(), String>;
    fn apply_staged_acl(&self, staged: &Path) -> Result<(), String>;
    fn validate_staged(&self, staged: &Path) -> Result<(), String>;
    fn atomic_replace(&self, staged: &Path, target: &Path) -> Result<(), String>;
    fn sync_parent_dir(&self, target: &Path) -> Result<(), String>;
    fn validate_restored_primary(&self, target: &Path) -> Result<(), String>;
    fn remove_file(&self, path: &Path) -> Result<(), String>;
}

pub struct RealRecoveryOps;

fn write_and_sync_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| format!("Failed to open '{}' for writing: {}", path.display(), e))?;
    file.write_all(bytes)
        .map_err(|e| format!("Failed to write '{}': {}", path.display(), e))?;
    file.sync_all()
        .map_err(|e| format!("Failed to sync '{}': {}", path.display(), e))
}

fn sync_existing_file(path: &Path) -> Result<(), String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("Failed to open '{}' for sync: {}", path.display(), e))?;
    file.sync_all()
        .map_err(|e| format!("Failed to sync '{}': {}", path.display(), e))
}

fn atomic_replace_write_through(src: &Path, dst: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        #[link(name = "kernel32")]
        extern "system" {
            fn MoveFileExW(
                lp_existing_file_name: *const u16,
                lp_new_file_name: *const u16,
                dw_flags: u32,
            ) -> i32;
            fn GetLastError() -> u32;
        }
        let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "MoveFileExW(WRITE_THROUGH) '{}' -> '{}' failed with Win32 error {}",
                src.display(),
                dst.display(),
                err
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(src, dst).map_err(|e| {
            format!(
                "Failed to atomically replace '{}' with '{}': {}",
                dst.display(),
                src.display(),
                e
            )
        })
    }
}

fn sync_parent_directory(target: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        if let Some(parent) = target.parent() {
            let dir = std::fs::File::open(parent).map_err(|e| {
                format!(
                    "Failed to open parent directory '{}' for sync: {}",
                    parent.display(),
                    e
                )
            })?;
            dir.sync_all().map_err(|e| {
                format!(
                    "Failed to sync parent directory '{}': {}",
                    parent.display(),
                    e
                )
            })?;
        }
    }
    #[cfg(not(unix))]
    {
        // On Windows, `MoveFileExW(..., MOVEFILE_WRITE_THROUGH)` requests NTFS metadata
        // write-through; unprivileged directory handles cannot reliably `FlushFileBuffers`.
        let _ = target;
    }
    Ok(())
}

fn apply_restrictive_file_permissions(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        restrict_windows_acl(path)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

impl RecoveryOps for RealRecoveryOps {
    fn validate_primary(&self, path: &Path) -> Result<(), String> {
        validate_registry_file(path).map(|_| ())
    }

    fn validate_backup(&self, backup: &Path) -> Result<(), String> {
        validate_registry_file(backup).map(|_| ())
    }

    fn stage_copy(&self, backup: &Path, staged: &Path) -> Result<(), String> {
        let bytes = std::fs::read(backup).map_err(|e| {
            format!(
                "Failed to read backup '{}' for staging: {}",
                backup.display(),
                e
            )
        })?;
        write_and_sync_file(staged, &bytes)
    }

    fn sync_staged(&self, staged: &Path) -> Result<(), String> {
        sync_existing_file(staged)
    }

    fn apply_staged_acl(&self, staged: &Path) -> Result<(), String> {
        apply_restrictive_file_permissions(staged)
    }

    fn validate_staged(&self, staged: &Path) -> Result<(), String> {
        validate_registry_file(staged).map(|_| ())
    }

    fn atomic_replace(&self, staged: &Path, target: &Path) -> Result<(), String> {
        atomic_replace_write_through(staged, target)
    }

    fn sync_parent_dir(&self, target: &Path) -> Result<(), String> {
        sync_parent_directory(target)
    }

    fn validate_restored_primary(&self, target: &Path) -> Result<(), String> {
        validate_registry_file(target).map(|_| ())
    }

    fn remove_file(&self, path: &Path) -> Result<(), String> {
        if !path.exists() {
            return Ok(());
        }
        std::fs::remove_file(path)
            .map_err(|e| format!("Failed to remove '{}': {}", path.display(), e))
    }
}

fn stage_backup_and_replace_primary(
    backup: &Path,
    target: &Path,
    ops: &dyn RecoveryOps,
) -> Result<(), String> {
    ops.validate_backup(backup)?;
    let staged = target.with_extension("json.recover.tmp");
    if let Err(e) = ops.stage_copy(backup, &staged) {
        let _ = ops.remove_file(&staged);
        return Err(e);
    }
    if let Err(e) = ops.sync_staged(&staged) {
        let _ = ops.remove_file(&staged);
        return Err(e);
    }
    if let Err(e) = ops.apply_staged_acl(&staged) {
        let _ = ops.remove_file(&staged);
        return Err(e);
    }
    if let Err(e) = ops.validate_staged(&staged) {
        let _ = ops.remove_file(&staged);
        return Err(e);
    }
    if let Err(e) = ops.atomic_replace(&staged, target) {
        let _ = ops.remove_file(&staged);
        return Err(e);
    }
    ops.sync_parent_dir(target)?;
    Ok(())
}

pub struct RealFilePersistenceOps;

impl PersistenceOps for RealFilePersistenceOps {
    fn ensure_dir(&self, dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())
    }

    fn apply_dir_acl(&self, dir: &Path) -> Result<(), String> {
        #[cfg(windows)]
        {
            restrict_windows_acl(dir)?;
        }
        #[cfg(not(windows))]
        {
            let _ = dir;
        }
        Ok(())
    }

    fn write_temp(&self, tmp: &Path, json: &str) -> Result<(), String> {
        write_and_sync_file(tmp, json.as_bytes())
    }

    fn sync_temp(&self, tmp: &Path) -> Result<(), String> {
        sync_existing_file(tmp)
    }

    fn apply_temp_acl(&self, tmp: &Path) -> Result<(), String> {
        apply_restrictive_file_permissions(tmp)
    }

    fn verify_temp_acl(&self, tmp: &Path) -> Result<(), String> {
        #[cfg(windows)]
        {
            verify_windows_acl(tmp)?;
        }
        #[cfg(not(windows))]
        {
            let _ = tmp;
        }
        Ok(())
    }

    fn backup_existing(&self, target: &Path, backup: &Path) -> Result<bool, String> {
        if !target.exists() {
            return Ok(false);
        }
        let bytes = std::fs::read(target).map_err(|e| {
            format!(
                "Failed to read '{}' for rollback backup: {}",
                target.display(),
                e
            )
        })?;
        write_and_sync_file(backup, &bytes).map_err(|e| {
            format!(
                "Failed to stage rollback backup '{}': {}",
                backup.display(),
                e
            )
        })?;
        #[cfg(windows)]
        if let Err(e) = restrict_windows_acl(backup) {
            let _ = std::fs::remove_file(backup);
            return Err(e);
        }
        #[cfg(windows)]
        if let Err(e) = verify_windows_acl(backup) {
            let _ = std::fs::remove_file(backup);
            return Err(e);
        }
        Ok(true)
    }

    fn atomic_replace(&self, tmp: &Path, target: &Path) -> Result<(), String> {
        atomic_replace_write_through(tmp, target)
    }

    fn sync_parent_dir(&self, target: &Path) -> Result<(), String> {
        sync_parent_directory(target)
    }

    fn verify_final_acl(&self, target: &Path) -> Result<(), String> {
        #[cfg(windows)]
        {
            verify_windows_acl(target)?;
        }
        #[cfg(not(windows))]
        {
            let _ = target;
        }
        Ok(())
    }

    fn restore_backup(&self, backup: &Path, target: &Path) -> Result<(), String> {
        stage_backup_and_replace_primary(backup, target, &RealRecoveryOps)
    }

    fn remove_file(&self, path: &Path) -> Result<(), String> {
        if !path.exists() {
            return Ok(());
        }
        std::fs::remove_file(path)
            .map_err(|e| format!("Failed to remove '{}': {}", path.display(), e))
    }
}

pub struct FileRegistryBackend {
    persistence_path: Option<PathBuf>,
    ops: Arc<dyn PersistenceOps>,
}

impl FileRegistryBackend {
    pub fn new(persistence_path: Option<PathBuf>) -> Self {
        Self {
            persistence_path,
            ops: Arc::new(RealFilePersistenceOps),
        }
    }

    pub fn with_ops(persistence_path: PathBuf, ops: Arc<dyn PersistenceOps>) -> Self {
        Self {
            persistence_path: Some(persistence_path),
            ops,
        }
    }
}

impl RegistryBackend for FileRegistryBackend {
    fn persist_json(&self, json: &str) -> Result<(), PersistError> {
        let Some(ref path) = self.persistence_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            self.ops.ensure_dir(parent).map_err(PersistError::clean)?;
            self.ops
                .apply_dir_acl(parent)
                .map_err(PersistError::clean)?;
        }
        let tmp = path.with_extension("json.tmp");
        let backup = path.with_extension("json.bak");

        if let Err(e) = self.ops.write_temp(&tmp, json) {
            let _ = self.ops.remove_file(&tmp);
            return Err(PersistError::clean(e));
        }
        if let Err(e) = self.ops.sync_temp(&tmp) {
            let _ = self.ops.remove_file(&tmp);
            return Err(PersistError::clean(e));
        }
        if let Err(e) = self.ops.apply_temp_acl(&tmp) {
            let _ = self.ops.remove_file(&tmp);
            return Err(PersistError::clean(e));
        }
        if let Err(e) = self.ops.verify_temp_acl(&tmp) {
            let _ = self.ops.remove_file(&tmp);
            return Err(PersistError::clean(e));
        }

        let had_backup = match self.ops.backup_existing(path, &backup) {
            Ok(b) => b,
            Err(e) => {
                let _ = self.ops.remove_file(&tmp);
                let _ = self.ops.remove_file(&backup);
                return Err(PersistError::clean(e));
            }
        };

        if let Err(e) = self.ops.atomic_replace(&tmp, path) {
            let _ = self.ops.remove_file(&tmp);
            if had_backup {
                let _ = self.ops.remove_file(&backup);
            }
            return Err(PersistError::clean(e));
        }

        if let Err(sync_err) = self.ops.sync_parent_dir(path) {
            return Err(PersistError::poisoned(format!(
                "Post-replace directory sync failed ({}); preserving backup '{}'",
                sync_err,
                backup.display()
            )));
        }

        if let Err(verify_err) = self.ops.verify_final_acl(path) {
            if had_backup {
                match self.ops.restore_backup(&backup, path) {
                    Ok(()) => {
                        if let Err(restored_err) = self.ops.verify_final_acl(path) {
                            return Err(PersistError::poisoned(format!(
                                "Post-replace ACL verification failed ({}); backup restored to primary but failed final verification ({}); preserving backup '{}'",
                                verify_err,
                                restored_err,
                                backup.display()
                            )));
                        }
                        if let Err(rm_err) = self.ops.remove_file(&backup) {
                            eprintln!(
                                "[WARN] DeviceRegistry rolled back '{}' but failed to remove backup '{}': {}",
                                path.display(),
                                backup.display(),
                                rm_err
                            );
                        }
                        return Err(PersistError::clean(format!(
                            "Post-replace ACL verification failed ({}); rolled back to verified backup",
                            verify_err
                        )));
                    }
                    Err(restore_err) => {
                        return Err(PersistError::poisoned(format!(
                            "Post-replace ACL verification failed ({}); backup restoration failed ({}); preserving backup '{}'",
                            verify_err,
                            restore_err,
                            backup.display()
                        )));
                    }
                }
            } else {
                match self.ops.remove_file(path) {
                    Ok(()) => {
                        return Err(PersistError::clean(format!(
                            "Post-replace ACL verification failed on initial creation ({}); removed unverified file",
                            verify_err
                        )));
                    }
                    Err(rm_err) => {
                        return Err(PersistError::poisoned(format!(
                            "Post-replace ACL verification failed on initial creation ({}); failed to remove '{}': {}",
                            verify_err,
                            path.display(),
                            rm_err
                        )));
                    }
                }
            }
        }

        if had_backup {
            if let Err(e) = self.ops.remove_file(&backup) {
                eprintln!(
                    "[WARN] DeviceRegistry committed '{}' but failed to remove stale backup '{}': {}",
                    path.display(),
                    backup.display(),
                    e
                );
            }
        }
        Ok(())
    }

    fn path(&self) -> Option<&Path> {
        self.persistence_path.as_deref()
    }
}

pub struct DeviceRegistry {
    records: RwLock<HashMap<String, StoredDeviceRecord>>,
    backend: Arc<dyn RegistryBackend>,
    poisoned_reason: RwLock<Option<String>>,
}

fn validate_registry_file(path: &Path) -> Result<Vec<StoredDeviceRecord>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read device registry '{}': {}", path.display(), e))?;
    if raw.trim().is_empty() {
        return Err(format!(
            "Device registry '{}' is empty/truncated (refusing to treat as valid)",
            path.display()
        ));
    }
    let list: Vec<StoredDeviceRecord> = serde_json::from_str(&raw)
        .map_err(|e| format!("Device registry '{}' is corrupted: {}", path.display(), e))?;
    #[cfg(windows)]
    verify_windows_acl(path)?;
    Ok(list)
}

impl DeviceRegistry {
    /// Creates an isolated ephemeral in-memory `DeviceRegistry` strictly for unit/integration tests.
    /// Production controller paths must use `DeviceRegistry::open_strict(...)` instead.
    pub fn in_memory_for_testing() -> Self {
        Self {
            records: RwLock::new(HashMap::new()),
            backend: Arc::new(FileRegistryBackend::new(None)),
            poisoned_reason: RwLock::new(None),
        }
    }

    /// Creates a `DeviceRegistry` backed by a custom `RegistryBackend` (for deterministic failure-injection tests).
    pub fn with_backend(backend: Arc<dyn RegistryBackend>) -> Self {
        Self {
            records: RwLock::new(HashMap::new()),
            backend,
            poisoned_reason: RwLock::new(None),
        }
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned_reason.read().is_some()
    }

    pub fn poisoned_reason(&self) -> Option<String> {
        self.poisoned_reason.read().clone()
    }

    /// Opens a persistent `DeviceRegistry` and fails closed if an existing registry
    /// file is corrupted or unreadable (never silently replacing it with an empty registry).
    pub fn open_strict(persistence_path: PathBuf) -> Result<Self, String> {
        Self::open_strict_with_migration(persistence_path, None)
    }

    /// Opens a persistent per-machine `DeviceRegistry` with crash recovery before cleanup,
    /// safely migrating an existing legacy per-user (`%LOCALAPPDATA%`) registry only when no
    /// primary or backup registry state exists.
    pub fn open_strict_with_migration(
        persistence_path: PathBuf,
        legacy_per_user_path: Option<&Path>,
    ) -> Result<Self, String> {
        Self::open_strict_with_recovery_ops(
            persistence_path,
            legacy_per_user_path,
            &RealRecoveryOps,
        )
    }

    /// Opens a persistent `DeviceRegistry` using an injectable `RecoveryOps` seam for
    /// deterministic crash-recovery failure-injection testing.
    pub fn open_strict_with_recovery_ops(
        persistence_path: PathBuf,
        legacy_per_user_path: Option<&Path>,
        recovery_ops: &dyn RecoveryOps,
    ) -> Result<Self, String> {
        let mut initial = HashMap::new();
        let tmp_path = persistence_path.with_extension("json.tmp");
        let recover_tmp_path = persistence_path.with_extension("json.recover.tmp");
        let bak_path = persistence_path.with_extension("json.bak");
        let backend = Arc::new(FileRegistryBackend::new(Some(persistence_path.clone())));

        if persistence_path.exists() {
            match recovery_ops.validate_primary(&persistence_path) {
                Ok(()) => {
                    let list = validate_registry_file(&persistence_path)?;
                    for rec in list {
                        initial.insert(rec.device_id.clone(), rec);
                    }
                    // Retire stale temp/recovery/backup ONLY after primary is validated.
                    for stale in [&tmp_path, &recover_tmp_path, &bak_path] {
                        if stale.exists() {
                            let _ = recovery_ops.remove_file(stale);
                        }
                    }
                }
                Err(primary_err) => {
                    if !bak_path.exists() {
                        return Err(format!(
                            "{} (no backup '{}' available; preserving files on disk)",
                            primary_err,
                            bak_path.display()
                        ));
                    }
                    stage_backup_and_replace_primary(&bak_path, &persistence_path, recovery_ops)
                        .map_err(|rec_err| {
                            format!(
                                "Primary registry invalid ({}); recovery from backup '{}' failed ({}); preserving backup and primary",
                                primary_err,
                                bak_path.display(),
                                rec_err
                            )
                        })?;
                    recovery_ops
                        .validate_restored_primary(&persistence_path)
                        .map_err(|post_err| {
                            format!(
                                "Primary registry invalid ({}); restored primary failed post-recovery validation ({}); preserving backup '{}'",
                                primary_err,
                                post_err,
                                bak_path.display()
                            )
                        })?;
                    let verified = validate_registry_file(&persistence_path)?;
                    let count = verified.len();
                    for rec in verified {
                        initial.insert(rec.device_id.clone(), rec);
                    }
                    // Only remove .bak after restored primary passes final validation.
                    if let Err(rm_err) = recovery_ops.remove_file(&bak_path) {
                        eprintln!(
                            "[WARN] DeviceRegistry recovered '{}' but failed to remove backup '{}': {}",
                            persistence_path.display(),
                            bak_path.display(),
                            rm_err
                        );
                    }
                    if tmp_path.exists() {
                        let _ = recovery_ops.remove_file(&tmp_path);
                    }
                    eprintln!(
                        "[DEVICE REGISTRY] Recovered {} device(s) from backup '{}' after primary failure ({}).",
                        count,
                        bak_path.display(),
                        primary_err
                    );
                }
            }

            if let Some(legacy) = legacy_per_user_path {
                if legacy != persistence_path.as_path() && legacy.exists() {
                    eprintln!(
                        "[WARN] Both per-machine device registry '{}' and legacy per-user registry '{}' exist; using per-machine registry.",
                        persistence_path.display(),
                        legacy.display()
                    );
                }
            }
        } else if bak_path.exists() {
            // Interrupted replacement or rollback where primary is missing but backup exists.
            stage_backup_and_replace_primary(&bak_path, &persistence_path, recovery_ops).map_err(
                |rec_err| {
                    format!(
                        "Primary registry '{}' is missing; recovery from backup '{}' failed ({}); preserving backup",
                        persistence_path.display(),
                        bak_path.display(),
                        rec_err
                    )
                },
            )?;
            recovery_ops
                .validate_restored_primary(&persistence_path)
                .map_err(|post_err| {
                    format!(
                        "Restored primary '{}' failed post-recovery validation ({}); preserving backup '{}'",
                        persistence_path.display(),
                        post_err,
                        bak_path.display()
                    )
                })?;
            let verified = validate_registry_file(&persistence_path)?;
            let count = verified.len();
            for rec in verified {
                initial.insert(rec.device_id.clone(), rec);
            }
            if let Err(rm_err) = recovery_ops.remove_file(&bak_path) {
                eprintln!(
                    "[WARN] DeviceRegistry recovered '{}' but failed to remove backup '{}': {}",
                    persistence_path.display(),
                    bak_path.display(),
                    rm_err
                );
            }
            if tmp_path.exists() {
                let _ = recovery_ops.remove_file(&tmp_path);
            }
            eprintln!(
                "[DEVICE REGISTRY] Recovered {} device(s) from backup '{}' to missing primary '{}'.",
                count,
                bak_path.display(),
                persistence_path.display()
            );
        } else {
            // Interrupted first-time creation: never promote uncommitted .tmp / .recover.tmp.
            for stale in [&tmp_path, &recover_tmp_path] {
                if stale.exists() {
                    let _ = recovery_ops.remove_file(stale);
                    eprintln!(
                        "[DEVICE REGISTRY] Removed uncommitted temporary file '{}' from interrupted initial setup.",
                        stale.display()
                    );
                }
            }
            if let Some(legacy) = legacy_per_user_path {
                if legacy != persistence_path.as_path() && legacy.exists() {
                    let raw = std::fs::read_to_string(legacy).map_err(|e| {
                        format!(
                            "Failed to read legacy per-user device registry '{}': {}",
                            legacy.display(),
                            e
                        )
                    })?;
                    if !raw.trim().is_empty() {
                        let list: Vec<StoredDeviceRecord> =
                            serde_json::from_str(&raw).map_err(|e| {
                                format!(
                                    "Legacy device registry '{}' is corrupted (refusing to migrate): {}",
                                    legacy.display(),
                                    e
                                )
                            })?;
                        for rec in &list {
                            initial.insert(rec.device_id.clone(), rec.clone());
                        }
                        let migrated_json =
                            serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
                        backend
                            .persist_json(&migrated_json)
                            .map_err(|e| e.message)?;
                        eprintln!(
                            "[DEVICE REGISTRY] Migrated {} device(s) from legacy per-user path '{}' to per-machine path '{}'.",
                            list.len(),
                            legacy.display(),
                            persistence_path.display()
                        );
                    }
                }
            }
        }

        Ok(Self {
            records: RwLock::new(initial),
            backend,
            poisoned_reason: RwLock::new(None),
        })
    }

    pub fn persistence_path(&self) -> Option<&Path> {
        self.backend.path()
    }

    fn ensure_not_poisoned(&self) -> Result<(), String> {
        if let Some(ref reason) = *self.poisoned_reason.read() {
            return Err(format!(
                "DeviceRegistry is poisoned after unrecovered persistence failure: {}",
                reason
            ));
        }
        Ok(())
    }

    pub fn enroll(
        &self,
        device_id: String,
        display_name: String,
    ) -> Result<(EnrolledDeviceView, String), String> {
        self.ensure_not_poisoned()?;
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
        self.ensure_not_poisoned()?;
        let mut staged = guard.clone();
        staged.insert(clean_id, rec);
        self.persist_map(&staged)?;
        *guard = staged;
        Ok((view, raw_token))
    }

    pub fn rotate(&self, device_id: &str) -> Result<(EnrolledDeviceView, String), String> {
        self.ensure_not_poisoned()?;
        let raw_token = generate_device_token()?;
        let token_hash_hex = hash_token_hex(&raw_token);
        let mut guard = self.records.write();
        self.ensure_not_poisoned()?;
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
        self.ensure_not_poisoned()?;
        let mut guard = self.records.write();
        self.ensure_not_poisoned()?;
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
        self.ensure_not_poisoned()?;
        let mut guard = self.records.write();
        self.ensure_not_poisoned()?;
        let mut staged = guard.clone();
        if staged.remove(device_id).is_none() {
            return Err(format!("Device '{}' not found", device_id));
        }
        self.persist_map(&staged)?;
        *guard = staged;
        Ok(())
    }

    pub fn authenticate(&self, device_id: &str, raw_token: &str) -> bool {
        if self.is_poisoned() {
            return false;
        }
        let candidate_hash = hash_token_hex(raw_token);
        let mut guard = self.records.write();
        if self.is_poisoned() {
            return false;
        }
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
        if let Err(err) = self.backend.persist_json(&json) {
            if err.consistency_compromised {
                *self.poisoned_reason.write() = Some(err.message.clone());
            }
            return Err(err.message);
        }
        Ok(())
    }
}

/// Applies a restrictive SDDL ACL (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;<current_user_sid>)`)
/// using native Win32 security APIs so only SYSTEM, Administrators, and the current user have access.
#[cfg(windows)]
pub fn restrict_windows_acl(path: &Path) -> Result<(), String> {
    use std::ffi::c_void;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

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

    restrict_windows_acl_for_sid_str(path, &sid_string)
}

#[cfg(windows)]
pub fn restrict_windows_acl_for_sid_str(path: &Path, user_sid_str: &str) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    #[link(name = "advapi32")]
    extern "system" {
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
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    let sddl = format!(
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{})",
        user_sid_str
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

/// Verifies on Windows via structured Win32 ACL inspection (`GetNamedSecurityInfoW`,
/// `GetSecurityDescriptorControl`, `GetAclInformation`, `GetAce`, `IsValidSid`/`GetLengthSid`,
/// and `EqualSid`) that `path` has a protected non-inherited DACL matching the deduplicated
/// expected principal set `[SYSTEM, Built-in Administrators, current process user SID]`
/// (3 ACEs for distinct principals; 2 ACEs when `current_user_sid` equals `SYSTEM` or
/// `Administrators`, such as `LocalSystem`, because `SetNamedSecurityInfoW` deduplicates
/// identical ACEs) with Full Control (`FILE_ALL_ACCESS` / `GENERIC_ALL`) and exact inheritance
/// flags (`0x00` on files, `OICI` = `0x03` on directories).
#[cfg(windows)]
pub fn verify_windows_acl(path: &Path) -> Result<(), String> {
    verify_windows_acl_with_expected_user_sid(path, None)
}

#[cfg(windows)]
pub fn verify_windows_acl_for_sid_str(
    path: &Path,
    expected_user_sid_str: &str,
) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSidToSidW(string_sid: *const u16, sid: *mut *mut c_void) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    struct LocalGuard(*mut c_void);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    let wide: Vec<u16> = std::ffi::OsStr::new(expected_user_sid_str)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut sid: *mut c_void = std::ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) } == 0 || sid.is_null() {
        return Err(format!(
            "ConvertStringSidToSidW failed for '{}'",
            expected_user_sid_str
        ));
    }
    let _guard = LocalGuard(sid);
    verify_windows_acl_with_expected_user_sid(path, Some(sid))
}

#[cfg(windows)]
fn verify_windows_acl_with_expected_user_sid(
    path: &Path,
    override_user_sid: Option<*mut std::ffi::c_void>,
) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const SE_DACL_PRESENT: u16 = 0x0004;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const OBJECT_INHERIT_ACE: u8 = 0x01;
    const CONTAINER_INHERIT_ACE: u8 = 0x02;
    const INHERITED_ACE: u8 = 0x10;
    const FILE_ALL_ACCESS_MASK: u32 = 0x001F_01FF;
    const GENERIC_ALL_MASK: u32 = 0x1000_0000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const MIN_ACE_HEADER_AND_MASK_BYTES: usize = 8;

    let expected_ace_flags: u8 = if path.is_dir() {
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    } else {
        0
    };

    #[repr(C)]
    struct AclSizeInformation {
        ace_count: u32,
        acl_bytes_in_use: u32,
        acl_bytes_free: u32,
    }

    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    #[repr(C)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }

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
        fn GetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;
        fn GetSecurityDescriptorControl(
            p_security_descriptor: *mut c_void,
            p_control: *mut u16,
            lpdw_revision: *mut u32,
        ) -> i32;
        fn GetAclInformation(
            p_acl: *mut c_void,
            p_acl_information: *mut c_void,
            n_acl_information_length: u32,
            dw_acl_information_class: u32,
        ) -> i32;
        fn GetAce(p_acl: *mut c_void, dw_ace_index: u32, p_ace: *mut *mut c_void) -> i32;
        fn IsValidSid(p_sid: *mut c_void) -> i32;
        fn GetLengthSid(p_sid: *mut c_void) -> u32;
        fn EqualSid(p_sid1: *mut c_void, p_sid2: *mut c_void) -> i32;
        fn ConvertStringSidToSidW(string_sid: *const u16, sid: *mut *mut c_void) -> i32;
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
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    struct LocalGuard(*mut c_void);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0) };
            }
        }
    }

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    let path_wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut sd: *mut c_void = std::ptr::null_mut();
    let mut dacl: *mut c_void = std::ptr::null_mut();
    let rc = unsafe {
        GetNamedSecurityInfoW(
            path_wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 || sd.is_null() {
        if !sd.is_null() {
            unsafe { LocalFree(sd) };
        }
        return Err(format!(
            "GetNamedSecurityInfoW failed on '{}' with Win32 code {}",
            path.display(),
            rc
        ));
    }
    let _sd_guard = LocalGuard(sd);

    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    let ok = unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) };
    if ok == 0 || (control & SE_DACL_PRESENT) == 0 || (control & SE_DACL_PROTECTED) == 0 {
        return Err(format!(
            "ACL on '{}' is missing or not protected (control=0x{:04x})",
            path.display(),
            control
        ));
    }
    if dacl.is_null() {
        return Err(format!(
            "ACL on '{}' has a NULL DACL (grants everyone full access)",
            path.display()
        ));
    }

    // Resolve current user SID (unless overridden for duplicate-SID testing)
    let mut user_buf: Vec<u8> = Vec::new();
    let user_sid = if let Some(sid) = override_user_sid {
        sid
    } else {
        let mut token: *mut c_void = std::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
            || token.is_null()
        {
            return Err("OpenProcessToken failed during ACL verification".into());
        }
        let _token_guard = HandleGuard(token);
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
        if needed < std::mem::size_of::<TokenUser>() as u32 {
            return Err("GetTokenInformation size query failed during ACL verification".into());
        }
        user_buf.resize(needed as usize, 0);
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                user_buf.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err("GetTokenInformation failed during ACL verification".into());
        }
        unsafe { (*(user_buf.as_ptr() as *const TokenUser)).user.sid }
    };

    // Resolve SY (S-1-5-18) and BA (S-1-5-32-544)
    let sy_w: Vec<u16> = "S-1-5-18".encode_utf16().chain(Some(0)).collect();
    let ba_w: Vec<u16> = "S-1-5-32-544".encode_utf16().chain(Some(0)).collect();
    let mut sy_sid: *mut c_void = std::ptr::null_mut();
    let mut ba_sid: *mut c_void = std::ptr::null_mut();
    if unsafe { ConvertStringSidToSidW(sy_w.as_ptr(), &mut sy_sid) } == 0 || sy_sid.is_null() {
        return Err("ConvertStringSidToSidW failed for SY".into());
    }
    let _sy_guard = LocalGuard(sy_sid);
    if unsafe { ConvertStringSidToSidW(ba_w.as_ptr(), &mut ba_sid) } == 0 || ba_sid.is_null() {
        return Err("ConvertStringSidToSidW failed for BA".into());
    }
    let _ba_guard = LocalGuard(ba_sid);

    let mut size_info = AclSizeInformation {
        ace_count: 0,
        acl_bytes_in_use: 0,
        acl_bytes_free: 0,
    };
    let ok = unsafe {
        GetAclInformation(
            dacl,
            &mut size_info as *mut AclSizeInformation as *mut c_void,
            std::mem::size_of::<AclSizeInformation>() as u32,
            ACL_SIZE_INFORMATION_CLASS,
        )
    };
    if ok == 0 {
        return Err(format!("GetAclInformation failed on '{}'", path.display()));
    }

    let mut unique_expected: Vec<*mut c_void> = Vec::with_capacity(3);
    for candidate in [sy_sid, ba_sid, user_sid] {
        if !unique_expected
            .iter()
            .any(|&existing| unsafe { EqualSid(existing, candidate) } != 0)
        {
            unique_expected.push(candidate);
        }
    }

    if size_info.ace_count as usize != unique_expected.len() {
        return Err(format!(
            "Expected exactly {} ACEs in protected DACL on '{}', found {}",
            unique_expected.len(),
            path.display(),
            size_info.ace_count
        ));
    }

    let mut matched = vec![false; unique_expected.len()];

    for idx in 0..size_info.ace_count {
        let mut ace_ptr: *mut c_void = std::ptr::null_mut();
        if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return Err(format!("GetAce({}) failed on '{}'", idx, path.display()));
        }
        let header = unsafe { &*(ace_ptr as *const AceHeader) };
        if (header.ace_size as usize) < std::mem::size_of::<AccessAllowedAce>() {
            return Err(format!(
                "ACE {} on '{}' has invalid ace_size {} (< {})",
                idx,
                path.display(),
                header.ace_size,
                std::mem::size_of::<AccessAllowedAce>()
            ));
        }
        if header.ace_type != ACCESS_ALLOWED_ACE_TYPE {
            return Err(format!(
                "Unexpected ACE type {} at index {} on '{}'",
                header.ace_type,
                idx,
                path.display()
            ));
        }
        if (header.ace_flags & INHERITED_ACE) != 0 {
            return Err(format!(
                "Inherited ACE at index {} on '{}' (expected protected non-inherited DACL)",
                idx,
                path.display()
            ));
        }
        if header.ace_flags != expected_ace_flags {
            return Err(format!(
                "Unexpected ACE inheritance flags 0x{:02x} at index {} on '{}' (expected 0x{:02x})",
                header.ace_flags,
                idx,
                path.display(),
                expected_ace_flags
            ));
        }
        let ace = unsafe { &*(ace_ptr as *const AccessAllowedAce) };
        if ace.mask != FILE_ALL_ACCESS_MASK && ace.mask != GENERIC_ALL_MASK {
            return Err(format!(
                "Unexpected ACE access mask 0x{:08x} at index {} on '{}'",
                ace.mask,
                idx,
                path.display()
            ));
        }

        let ace_sid = (&ace.sid_start as *const u32) as *mut c_void;
        if unsafe { IsValidSid(ace_sid) } == 0 {
            return Err(format!(
                "ACE {} on '{}' contains an invalid SID",
                idx,
                path.display()
            ));
        }
        let sid_len = unsafe { GetLengthSid(ace_sid) } as usize;
        if MIN_ACE_HEADER_AND_MASK_BYTES + sid_len != header.ace_size as usize {
            return Err(format!(
                "ACE {} on '{}' has invalid size: header+mask+SID ({}) != ace_size ({})",
                idx,
                path.display(),
                MIN_ACE_HEADER_AND_MASK_BYTES + sid_len,
                header.ace_size
            ));
        }

        if let Some(slot) = (0..unique_expected.len())
            .find(|&s| !matched[s] && unsafe { EqualSid(ace_sid, unique_expected[s]) } != 0)
        {
            matched[slot] = true;
        } else if unique_expected
            .iter()
            .any(|&exp| unsafe { EqualSid(ace_sid, exp) } != 0)
        {
            return Err(format!(
                "Unexpected duplicate principal SID in ACE {} on '{}'",
                idx,
                path.display()
            ));
        } else {
            return Err(format!(
                "Unexpected principal SID in ACE {} on '{}'",
                idx,
                path.display()
            ));
        }
    }

    if !matched.iter().all(|&m| m) {
        return Err(format!(
            "ACL on '{}' is missing required principals (matched={:?})",
            path.display(),
            matched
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

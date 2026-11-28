use fs2::FileExt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

/// Atomically writes data to `path` using a temporary file, exclusive file locking, flush, sync_all, and rename.
pub fn atomic_write_file(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(windows)]
        let _ = crate::platform::ensure_secure_dacl(parent);
    }

    let lock_path = path.with_extension("lock");
    let lock_file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    lock_file.lock_exclusive()?;

    let temp_path = path.with_extension(format!("tmp.{}", std::process::id()));
    let res = (|| -> io::Result<()> {
        let mut f = File::create(&temp_path)?;
        f.write_all(data)?;
        f.flush()?;
        f.sync_all()?;
        drop(f);
        fs::rename(&temp_path, path)?;
        #[cfg(windows)]
        let _ = crate::platform::ensure_secure_dacl(path);
        Ok(())
    })();

    let _ = fs::remove_file(&temp_path);
    let _ = FileExt::unlock(&lock_file);
    drop(lock_file);
    // Note: Do NOT unlink lock_path. Keeping the lock file on disk ensures all
    // concurrent processes synchronize on the exact same inode.

    res
}

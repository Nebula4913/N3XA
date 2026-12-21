//! Bounded, concurrency-safe, symlink-resistant log writer and segment rotation.
//!
//! Security properties (`AUD-V101R-003`):
//! - Rejects symlink active log paths and symlink backup targets (`O_NOFOLLOW`).
//! - Validates parent directories are real directories without world-writable bits.
//! - Enforces bounded file size and bounded backup file counts (`N3XA_SECURITY_LOG_MAX_BYTES`,
//!   `N3XA_SECURITY_LOG_MAX_FILES`) under an in-process mutex lock.
//! - Strips ASCII control characters (`\r`, `\n`, NUL, ANSI escapes) to mitigate log injection.
//! - Strictly separate from `ledger.rs`, which implements cryptographically chained/signed
//!   ML-DSA-65 forensic archival segments instead of plaintext rotation/deletion.

use chrono::Local;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex as StdMutex, OnceLock};

use crate::security_acl::{open_no_follow_append, validate_parent_dir_safe};

pub const DEFAULT_SECURITY_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;
pub const MIN_SECURITY_LOG_MAX_BYTES: u64 = 4096;
pub const DEFAULT_SECURITY_LOG_MAX_FILES: usize = 5;
pub const MAX_SECURITY_LOG_FILES_CAP: usize = 20;

static LOG_ROTATE_LOCK: OnceLock<StdMutex<()>> = OnceLock::new();
static DAEMON_LOG_ROTATE_LOCK: OnceLock<StdMutex<()>> = OnceLock::new();

#[derive(Debug, Clone, Copy)]
pub struct RotatingLogPolicy {
    pub max_bytes: u64,
    pub max_files: usize,
    pub mode_unix: u32,
}

impl Default for RotatingLogPolicy {
    fn default() -> Self {
        Self::from_env()
    }
}

impl RotatingLogPolicy {
    pub fn from_env() -> Self {
        let max_bytes = std::env::var("N3XA_SECURITY_LOG_MAX_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|v| v.max(MIN_SECURITY_LOG_MAX_BYTES))
            .unwrap_or(DEFAULT_SECURITY_LOG_MAX_BYTES);
        let max_files = std::env::var("N3XA_SECURITY_LOG_MAX_FILES")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map(|v| v.clamp(1, MAX_SECURITY_LOG_FILES_CAP))
            .unwrap_or(DEFAULT_SECURITY_LOG_MAX_FILES);
        Self {
            max_bytes,
            max_files,
            mode_unix: 0o600,
        }
    }

    pub fn daemon_from_env() -> Self {
        let max_bytes = std::env::var("N3XA_DAEMON_LOG_MAX_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|v| v.max(MIN_SECURITY_LOG_MAX_BYTES))
            .unwrap_or(DEFAULT_SECURITY_LOG_MAX_BYTES);
        let max_files = std::env::var("N3XA_DAEMON_LOG_MAX_FILES")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map(|v| v.clamp(1, MAX_SECURITY_LOG_FILES_CAP))
            .unwrap_or(DEFAULT_SECURITY_LOG_MAX_FILES);
        Self {
            max_bytes,
            max_files,
            mode_unix: 0o600,
        }
    }
}

pub fn sanitize_log_message(msg: &str) -> String {
    msg.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(1536)
        .collect()
}

fn ensure_not_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "CRITICAL: Refusing symlink or non-regular log path '{}'.",
                path.display()
            ));
        }
    }
    Ok(())
}

fn backup_path_for(path: &Path, idx: usize) -> PathBuf {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("n3xa.log");
    path.with_file_name(format!("{}.{}", fname, idx))
}

fn rotate_backups_locked(path: &Path, max_files: usize, mode_unix: u32) -> Result<(), String> {
    let cap = max_files.clamp(1, MAX_SECURITY_LOG_FILES_CAP);

    // Reject symlinks on any backup slot before shifting files.
    for i in 1..=cap {
        ensure_not_symlink(&backup_path_for(path, i))?;
    }

    let oldest = backup_path_for(path, cap);
    if oldest.exists() {
        fs::remove_file(&oldest).map_err(|e| {
            format!(
                "Failed pruning oldest rotated log '{}': {}",
                oldest.display(),
                e
            )
        })?;
    }

    for i in (1..cap).rev() {
        let src = backup_path_for(path, i);
        let dst = backup_path_for(path, i + 1);
        if src.exists() {
            fs::rename(&src, &dst).map_err(|e| {
                format!(
                    "Failed shifting rotated log '{}' -> '{}': {}",
                    src.display(),
                    dst.display(),
                    e
                )
            })?;
        }
    }

    let first_backup = backup_path_for(path, 1);
    if path.exists() {
        ensure_not_symlink(path)?;
        fs::rename(path, &first_backup).map_err(|e| {
            format!(
                "Failed rotating active log '{}' -> '{}': {}",
                path.display(),
                first_backup.display(),
                e
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&first_backup, fs::Permissions::from_mode(mode_unix));
        }
        #[cfg(not(unix))]
        {
            let _ = mode_unix;
        }
    }
    Ok(())
}

/// Append a timestamped line safely to `path` under mutex serialization, rotating
/// up to `policy.max_files` backups when `path` reaches `policy.max_bytes`.
pub fn append_bounded_log_line(
    path: &Path,
    msg: &str,
    policy: &RotatingLogPolicy,
) -> Result<(), String> {
    let lock = LOG_ROTATE_LOCK.get_or_init(|| StdMutex::new(()));
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            validate_parent_dir_safe(parent, false)?;
        }
    }
    ensure_not_symlink(path)?;

    let sanitized = sanitize_log_message(msg);
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let formatted = format!("{} - INFO - {}\n", timestamp, sanitized);

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.len().saturating_add(formatted.len() as u64) > policy.max_bytes && meta.len() > 0 {
            rotate_backups_locked(path, policy.max_files, policy.mode_unix)?;
        }
    }

    let mut file = open_no_follow_append(path, policy.mode_unix, false)?;
    file.write_all(formatted.as_bytes())
        .and_then(|_| file.flush())
        .map_err(|e| format!("Failed appending log '{}': {}", path.display(), e))?;
    Ok(())
}

/// Convenience helper for `n3xa_security.log` in current working directory.
pub fn append_security_log(msg: &str) {
    let policy = RotatingLogPolicy::from_env();
    let path = Path::new("n3xa_security.log");
    if let Err(e) = append_bounded_log_line(path, msg, &policy) {
        eprintln!("[⚠️] Security log write refused: {}", e);
    }
}

/// Rotate the daemon's live stdout/stderr sink (`n3xa_daemon.log`) when it exceeds
/// `N3XA_DAEMON_LOG_MAX_BYTES`, atomically rebinding stdout/stderr via `dup2` on Unix.
pub fn rotate_daemon_log_if_needed(path: &Path) -> Result<bool, String> {
    let policy = RotatingLogPolicy::daemon_from_env();
    let lock = DAEMON_LOG_ROTATE_LOCK.get_or_init(|| StdMutex::new(()));
    let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            validate_parent_dir_safe(parent, false)?;
        }
    }
    ensure_not_symlink(path)?;

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return Ok(false),
    };
    if meta.len() < policy.max_bytes {
        return Ok(false);
    }

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        rotate_backups_locked(path, policy.max_files, policy.mode_unix)?;
        let fresh = open_no_follow_append(path, policy.mode_unix, true)?;
        let fd = fresh.as_raw_fd();
        unsafe {
            libc::dup2(fd, libc::STDOUT_FILENO);
            libc::dup2(fd, libc::STDERR_FILENO);
        }
        Ok(true)
    }

    #[cfg(not(unix))]
    {
        // On Windows, active child stdout holds a file handle lock; rotation happens cleanly
        // at daemon startup inside n3xa_cli.py before spawning the detached process.
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn test_bounded_rotation_and_max_files_cap_aud_v101r_003() {
        let dir = format!("target/test_safelog_rot_{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        crate::security_acl::ensure_secure_dir(Path::new(&dir)).unwrap();
        let log_path = Path::new(&dir).join("n3xa_security.log");

        let policy = RotatingLogPolicy {
            max_bytes: 256,
            max_files: 3,
            mode_unix: 0o600,
        };

        for i in 0..45 {
            append_bounded_log_line(
                &log_path,
                &format!("event-{:02} payload-padding-to-force-rotation-cleanly", i),
                &policy,
            )
            .unwrap();
        }

        // Active log must remain <= max_bytes (or single line) and <= 3 backups exist
        assert!(fs::metadata(&log_path).unwrap().len() <= policy.max_bytes);
        assert!(Path::new(&dir).join("n3xa_security.log.1").exists());
        assert!(Path::new(&dir).join("n3xa_security.log.2").exists());
        assert!(Path::new(&dir).join("n3xa_security.log.3").exists());
        assert!(!Path::new(&dir).join("n3xa_security.log.4").exists());

        // Reopen/append simulates process restart recovery into existing bounded log
        append_bounded_log_line(&log_path, "post-restart-event\r\nforged-newline", &policy)
            .unwrap();
        let active_text = fs::read_to_string(&log_path).unwrap();
        assert!(!active_text.contains("post-restart-event\nforged-newline"));
        assert!(!active_text.contains("post-restart-event\r\nforged-newline"));
        assert!(active_text.contains("post-restart-event  forged-newline"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_concurrent_log_writers_preserve_lines_without_corruption_aud_v101r_003() {
        let dir = format!("target/test_safelog_conc_{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        crate::security_acl::ensure_secure_dir(Path::new(&dir)).unwrap();
        let log_path = Arc::new(Path::new(&dir).join("n3xa_daemon.log"));
        let policy = Arc::new(RotatingLogPolicy {
            max_bytes: 512,
            max_files: 4,
            mode_unix: 0o600,
        });

        let mut handles = Vec::new();
        for tid in 0..6 {
            let p = Arc::clone(&log_path);
            let pol = Arc::clone(&policy);
            handles.push(std::thread::spawn(move || {
                for seq in 0..20 {
                    append_bounded_log_line(
                        &p,
                        &format!("thread={} seq={} heartbeat-check", tid, seq),
                        &pol,
                    )
                    .unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let active_lines = fs::read_to_string(&*log_path).unwrap();
        for line in active_lines.lines() {
            assert!(
                line.contains(" - INFO - thread="),
                "Concurrent write tore line: {}",
                line
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_symlink_and_permissive_parent_rejected_aud_v101r_003() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = format!("target/test_safelog_sym_{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        crate::security_acl::ensure_secure_dir(Path::new(&dir)).unwrap();

        let target_victim = Path::new(&dir).join("victim.txt");
        fs::write(&target_victim, b"DO_NOT_OVERWRITE\n").unwrap();
        let link_log = Path::new(&dir).join("n3xa_security.log");
        symlink(&target_victim, &link_log).unwrap();

        let policy = RotatingLogPolicy {
            max_bytes: 1024,
            max_files: 2,
            mode_unix: 0o600,
        };
        assert!(append_bounded_log_line(&link_log, "attack", &policy).is_err());
        assert_eq!(
            fs::read_to_string(&target_victim).unwrap(),
            "DO_NOT_OVERWRITE\n"
        );

        // World-writable parent dir must also be refused
        let open_dir = Path::new(&dir).join("world_open");
        fs::create_dir(&open_dir).unwrap();
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o777)).unwrap();
        let log_in_open = open_dir.join("n3xa_security.log");
        assert!(append_bounded_log_line(&log_in_open, "msg", &policy).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}

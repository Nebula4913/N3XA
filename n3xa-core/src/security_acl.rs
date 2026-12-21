//! Cross-Platform Cryptographic Key/Log Filesystem Hardening & Windows NTFS ACL Controls
//!
//! Security Guarantees (`AUD-V101-006`, `AUD-V101R-003`):
//! - Unix:
//!   - Atomic secret writes use `O_CREAT | O_EXCL | O_NOFOLLOW` with mode `0o600` (dirs `0o700`).
//!   - Log appends use `O_NOFOLLOW`, rejecting symlinks atomically in kernel (`ELOOP`), verifying
//!     regular-file (`is_file()`) metadata, owner UID match, and parent directory safety.
//!   - Existing secret key files/manifests with `mode & 0o077 != 0` or symlinks fail closed.
//! - Windows:
//!   - Native Win32 Security Descriptor enforcement (`SetNamedSecurityInfoW` with
//!     `DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION`) using SDDL built
//!     strictly for the current process token user SID, `NT AUTHORITY\SYSTEM` (`SY`), and
//!     `BUILTIN\Administrators` (`BA`), stripping all inherited ACEs (`D:P`).
//!   - Immediately re-queries and verifies the on-disk DACL (`GetNamedSecurityInfoW` +
//!     `verify_protected_dacl_sddl`), failing closed if permissive or inherited ACEs exist.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Validate a Windows SID string (`S-1-...`) before embedding into SDDL.
pub fn validate_sid_string(sid: &str) -> Result<(), String> {
    let trimmed = sid.trim();
    if !trimmed.starts_with("S-1-") || trimmed.len() < 6 || trimmed.len() > 128 {
        return Err(format!("Invalid Windows SID format: '{}'", sid));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_digit() || c == 'S' || c == '-')
    {
        return Err(format!(
            "Windows SID contains invalid characters: '{}'",
            sid
        ));
    }
    Ok(())
}

/// Build a protected Windows SDDL string (`D:P`) granting Full Access (`FA`)
/// exclusively to `NT AUTHORITY\SYSTEM` (`SY`), `BUILTIN\Administrators` (`BA`),
/// and the process owner SID. Inheritance is strictly disabled (`P`).
pub fn build_protected_dacl_sddl(owner_sid: &str, is_dir: bool) -> Result<String, String> {
    validate_sid_string(owner_sid)?;
    let sid = owner_sid.trim();
    let ace_flags = if is_dir { "OICI" } else { "" };
    Ok(format!(
        "D:P(A;{f};FA;;;SY)(A;{f};FA;;;BA)(A;{f};FA;;;{sid})",
        f = ace_flags,
        sid = sid
    ))
}

/// Verify an inspected SDDL DACL string strictly blocks inheritance and permits access
/// solely to `SY`, `BA`, and `expected_user_sid`.
pub fn verify_protected_dacl_sddl(sddl: &str, expected_user_sid: &str) -> Result<(), String> {
    validate_sid_string(expected_user_sid)?;
    let expected_sid = expected_user_sid.trim();

    let d_idx = sddl
        .find("D:")
        .ok_or_else(|| "Windows security descriptor missing DACL (D:)".to_string())?;
    let after_d = &sddl[d_idx + 2..];
    // Cut off optional SACL (`S:`) section if present
    let dacl_section = match after_d.find("S:") {
        Some(s_pos) => &after_d[..s_pos],
        None => after_d,
    };

    let first_paren = dacl_section.find('(').ok_or_else(|| {
        "Windows DACL contains zero ACE entries (unexpected lock/empty DACL)".to_string()
    })?;
    let dacl_flags = &dacl_section[..first_paren];

    if !dacl_flags.contains('P') {
        return Err(format!(
            "CRITICAL: Windows DACL is not protected against permission inheritance (flags='{}').",
            dacl_flags
        ));
    }
    if dacl_flags.contains("AI") {
        return Err(format!(
            "CRITICAL: Windows DACL permits automatic inheritance ('{}').",
            dacl_flags
        ));
    }

    let aces_str = &dacl_section[first_paren..];
    let mut saw_owner_ace = false;
    let mut idx = 0;
    let bytes = aces_str.as_bytes();
    while idx < bytes.len() {
        if bytes[idx] != b'(' {
            idx += 1;
            continue;
        }
        let end_rel = aces_str[idx + 1..]
            .find(')')
            .ok_or_else(|| "Malformed Windows SDDL ACE clause".to_string())?;
        let clause = &aces_str[idx + 1..idx + 1 + end_rel];
        idx += end_rel + 2;

        let parts: Vec<&str> = clause.split(';').collect();
        if parts.len() != 6 {
            return Err(format!("Malformed ACE tuple in DACL: '({})'", clause));
        }
        let ace_type = parts[0].trim();
        let ace_flags = parts[1].trim();
        let trustee = parts[5].trim();

        if ace_flags.contains("ID") {
            return Err(format!(
                "CRITICAL: Inherited ACE detected in secret DACL: '({})'",
                clause
            ));
        }
        if ace_type != "A" {
            return Err(format!(
                "CRITICAL: Unexpected non-allow ACE type '{}' in secret DACL.",
                ace_type
            ));
        }

        let allowed_trustee = trustee == "SY"
            || trustee == "S-1-5-18"
            || trustee == "BA"
            || trustee == "S-1-5-32-544"
            || trustee == expected_sid;
        if !allowed_trustee {
            return Err(format!(
                "CRITICAL: Permissive or unexpected Windows principal '{}' in secret DACL.",
                trustee
            ));
        }
        if trustee == expected_sid {
            saw_owner_ace = true;
        }
    }

    if !saw_owner_ace {
        return Err(format!(
            "CRITICAL: Windows secret DACL does not grant access to active owner SID '{}'.",
            expected_sid
        ));
    }

    Ok(())
}

#[cfg(unix)]
pub fn current_effective_uid() -> Option<u32> {
    // Safe reading via libc::geteuid()
    Some(unsafe { libc::geteuid() })
}

#[cfg(windows)]
mod win_acl {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
        SetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SDDL_REVISION_1,
        TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Memory::LocalFree;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn wide_null(s: &OsStr) -> Vec<u16> {
        let mut v: Vec<u16> = s.encode_wide().collect();
        v.push(0);
        v
    }

    unsafe fn pwstr_to_string(ptr: *const u16) -> Result<String, String> {
        if ptr.is_null() {
            return Err("Null wide string pointer from Win32 security API".to_string());
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        Ok(String::from_utf16_lossy(slice))
    }

    pub fn current_process_user_sid() -> Result<String, String> {
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err("OpenProcessToken failed inspecting current user SID".to_string());
            }
            let mut needed: u32 = 0;
            let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            if needed == 0 {
                CloseHandle(token);
                return Err("GetTokenInformation(TokenUser) returned zero length".to_string());
            }
            let mut buf = vec![0u8; needed as usize];
            let ok = GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr() as *mut _,
                needed,
                &mut needed,
            );
            CloseHandle(token);
            if ok == 0 {
                return Err("GetTokenInformation(TokenUser) failed".to_string());
            }
            let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut sid_str_ptr: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(token_user.User.Sid, &mut sid_str_ptr) == 0 {
                return Err("ConvertSidToStringSidW failed".to_string());
            }
            let res = pwstr_to_string(sid_str_ptr);
            LocalFree(sid_str_ptr as HLOCAL);
            res
        }
    }

    pub fn apply_and_verify_protected_acl(path: &Path, is_dir: bool) -> Result<(), String> {
        let user_sid = current_process_user_sid()?;
        let sddl = build_protected_dacl_sddl(&user_sid, is_dir)?;
        let sddl_w = wide_null(OsStr::new(&sddl));
        let path_w = wide_null(path.as_os_str());

        unsafe {
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW failed".to_string(),
                );
            }

            // Extract DACL pointer from parsed security descriptor
            let mut dacl_present: i32 = 0;
            let mut dacl_defaulted: i32 = 0;
            let mut p_dacl = std::ptr::null_mut();
            let got_dacl = windows_sys::Win32::Security::GetSecurityDescriptorDacl(
                sd,
                &mut dacl_present,
                &mut p_dacl,
                &mut dacl_defaulted,
            );
            if got_dacl == 0 || dacl_present == 0 || p_dacl.is_null() {
                LocalFree(sd as HLOCAL);
                return Err(
                    "Failed extracting DACL from constructed security descriptor".to_string(),
                );
            }

            let status = SetNamedSecurityInfoW(
                path_w.as_ptr() as *mut u16,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                p_dacl,
                std::ptr::null_mut(),
            );
            LocalFree(sd as HLOCAL);
            if status != ERROR_SUCCESS {
                return Err(format!(
                    "SetNamedSecurityInfoW failed setting protected DACL on {} (Win32 error {})",
                    path.display(),
                    status
                ));
            }
        }

        verify_existing_protected_acl(path)
    }

    pub fn verify_existing_protected_acl(path: &Path) -> Result<(), String> {
        let user_sid = current_process_user_sid()?;
        let path_w = wide_null(path.as_os_str());
        unsafe {
            let mut p_owner: PSID = std::ptr::null_mut();
            let mut p_dacl = std::ptr::null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let status = GetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION
                    | windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION,
                &mut p_owner,
                std::ptr::null_mut(),
                &mut p_dacl,
                std::ptr::null_mut(),
                &mut sd,
            );
            if status != ERROR_SUCCESS {
                return Err(format!(
                    "GetNamedSecurityInfoW failed inspecting {} (Win32 error {})",
                    path.display(),
                    status
                ));
            }

            let mut owner_ok = false;
            if !p_owner.is_null() {
                let mut owner_ptr: *mut u16 = std::ptr::null_mut();
                if ConvertSidToStringSidW(p_owner, &mut owner_ptr) != 0 {
                    if let Ok(owner_str) = pwstr_to_string(owner_ptr) {
                        owner_ok = owner_str == user_sid
                            || owner_str == "S-1-5-18"
                            || owner_str == "S-1-5-32-544";
                    }
                    LocalFree(owner_ptr as HLOCAL);
                }
            }

            let mut sddl_ptr: *mut u16 = std::ptr::null_mut();
            let mut sddl_len: u32 = 0;
            let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut sddl_ptr,
                &mut sddl_len,
            );
            let sddl_res = if ok != 0 {
                let s = pwstr_to_string(sddl_ptr);
                LocalFree(sddl_ptr as HLOCAL);
                s
            } else {
                Err("ConvertSecurityDescriptorToStringSecurityDescriptorW failed".to_string())
            };
            LocalFree(sd as HLOCAL);

            if !owner_ok {
                return Err(format!(
                    "CRITICAL: Secret path {} has untrusted Windows owner.",
                    path.display()
                ));
            }
            let sddl_str = sddl_res?;
            verify_protected_dacl_sddl(&sddl_str, &user_sid)
        }
    }
}

/// Validate that a parent directory exists, is a real directory (not a symlink),
/// is owned cleanly, and is not dangerously world-writable (unless sticky OS temp).
pub fn validate_parent_dir_safe(parent: &Path, strict_no_sticky_temp: bool) -> Result<(), String> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    let meta = fs::symlink_metadata(parent).map_err(|e| {
        format!(
            "Cannot inspect parent directory '{}': {}",
            parent.display(),
            e
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "CRITICAL: Parent path '{}' is a symlink or non-directory.",
            parent.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode() & 0o7777;
        let world_writable = (mode & 0o002) != 0;
        let sticky = (mode & 0o1000) != 0;
        if world_writable && (strict_no_sticky_temp || !sticky) {
            return Err(format!(
                "CRITICAL: Parent directory '{}' is world-writable (mode {:04o}).",
                parent.display(),
                mode
            ));
        }
        if strict_no_sticky_temp && (mode & 0o022) != 0 {
            return Err(format!(
                "CRITICAL: Secret parent directory '{}' is group/world-writable (mode {:04o}).",
                parent.display(),
                mode
            ));
        }
        let owner = meta.uid();
        if let Some(euid) = current_effective_uid() {
            if owner != 0 && owner != euid {
                return Err(format!(
                    "CRITICAL: Parent directory '{}' owned by untrusted UID {} (expected 0 or {}).",
                    parent.display(),
                    owner,
                    euid
                ));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = strict_no_sticky_temp;
    }
    Ok(())
}

/// Ensure a directory exists with restrictive permissions (`0o700` on Unix,
/// protected owner-only DACL on Windows), refusing symlink substitution.
pub fn ensure_secure_dir(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "CRITICAL: Secure directory path '{}' is a symlink or non-directory.",
                path.display()
            ));
        }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .map_err(|e| format!("Failed creating secure dir '{}': {}", path.display(), e))?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(path)
                .map_err(|e| format!("Failed creating secure dir '{}': {}", path.display(), e))?;
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| {
            format!(
                "Failed restricting dir permissions '{}': {}",
                path.display(),
                e
            )
        })?;
        validate_parent_dir_safe(path, true)?;
    }
    #[cfg(windows)]
    {
        win_acl::apply_and_verify_protected_acl(path, true)?;
    }
    Ok(())
}

/// Verify an existing secret file (`*.sec`, `*.sec.enc`, `n3xa_keystore.json`, `n3xa_auth.json`,
/// TLS private key) is NOT a symlink, is owned by current user/root, and has strict ACLs.
/// Fails closed if permissions are overly permissive.
pub fn verify_secret_file_permissions(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Cannot inspect secret file '{}': {}", path.display(), e))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "CRITICAL: Secret path '{}' is a symlink or non-regular file.",
            path.display()
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = meta.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "CRITICAL: Secret file '{}' has overly permissive mode {:04o}; expected 0600.",
                path.display(),
                mode
            ));
        }
        if let Some(euid) = current_effective_uid() {
            let owner = meta.uid();
            if owner != 0 && owner != euid {
                return Err(format!(
                    "CRITICAL: Secret file '{}' owned by untrusted UID {}.",
                    path.display(),
                    owner
                ));
            }
        }
    }

    #[cfg(windows)]
    {
        win_acl::verify_existing_protected_acl(path)?;
    }

    Ok(())
}

/// Open a regular file for appending without following symlinks (`O_NOFOLLOW`),
/// verifying parent directory safety and post-open descriptor ownership/type.
pub fn open_no_follow_append(
    path: &Path,
    mode_unix: u32,
    check_secret_mode: bool,
) -> Result<File, String> {
    if let Some(parent) = path.parent() {
        validate_parent_dir_safe(parent, false)?;
    }
    if let Ok(pre) = fs::symlink_metadata(path) {
        if pre.file_type().is_symlink() {
            return Err(format!(
                "CRITICAL: Refusing to open symlink target '{}'.",
                path.display()
            ));
        }
    }

    let file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .create(true)
                .append(true)
                .mode(mode_unix)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .map_err(|e| {
                    format!(
                        "Safe open(O_NOFOLLOW) failed on '{}': {}",
                        path.display(),
                        e
                    )
                })?
        }
        #[cfg(not(unix))]
        {
            let _ = mode_unix;
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| format!("Safe open failed on '{}': {}", path.display(), e))?
        }
    };

    let meta = file
        .metadata()
        .map_err(|e| format!("Failed fstat on '{}': {}", path.display(), e))?;
    if !meta.is_file() {
        return Err(format!(
            "CRITICAL: '{}' is not a regular file.",
            path.display()
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = meta.uid();
        if let Some(euid) = current_effective_uid() {
            if owner != 0 && owner != euid {
                return Err(format!(
                    "CRITICAL: File '{}' owned by untrusted UID {}.",
                    path.display(),
                    owner
                ));
            }
        }
        if check_secret_mode && (meta.mode() & 0o077) != 0 {
            return Err(format!(
                "CRITICAL: File '{}' has permissive mode {:04o}.",
                path.display(),
                meta.mode() & 0o777
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = check_secret_mode;
    }

    Ok(file)
}

/// Atomically write data via temp file with `create_new(true)`, `O_NOFOLLOW`,
/// restrictive Unix mode / Windows protected DACL, `sync_all()`, and atomic rename.
pub fn write_restricted_atomic(
    path: &Path,
    data: &[u8],
    secret: bool,
    secure_parent_dir: bool,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if secure_parent_dir {
                ensure_secure_dir(parent)?;
            } else {
                validate_parent_dir_safe(parent, false)?;
            }
        }
    }
    if let Ok(pre) = fs::symlink_metadata(path) {
        if pre.file_type().is_symlink() {
            return Err(format!(
                "CRITICAL: Refusing atomic write over symlink target '{}'.",
                path.display()
            ));
        }
    }

    let tmp_name = format!(
        "{}.tmp.{}.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("n3xa"),
        std::process::id(),
        now_millis()
    );
    let tmp_path = path.with_file_name(tmp_name);

    let mut file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mode = if secret { 0o600 } else { 0o644 };
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp_path)
                .map_err(|e| format!("Failed creating temp file '{}': {}", tmp_path.display(), e))?
        }
        #[cfg(not(unix))]
        {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|e| format!("Failed creating temp file '{}': {}", tmp_path.display(), e))?
        }
    };

    if let Err(e) = file.write_all(data).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed writing temp file '{}': {}",
            tmp_path.display(),
            e
        ));
    }
    drop(file);

    #[cfg(windows)]
    if secret {
        if let Err(e) = win_acl::apply_and_verify_protected_acl(&tmp_path, false) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed promoting temp file '{}' to '{}': {}",
            tmp_path.display(),
            path.display(),
            e
        ));
    }

    if secret {
        verify_secret_file_permissions(path)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sddl_builder_and_verification_accepts_strict_owner_only() {
        let user_sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
        let file_sddl = build_protected_dacl_sddl(user_sid, false).unwrap();
        assert_eq!(
            file_sddl,
            "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-5-21-3623811015-3361044348-30300820-1013)"
        );
        assert!(verify_protected_dacl_sddl(&file_sddl, user_sid).is_ok());

        let dir_sddl = build_protected_dacl_sddl(user_sid, true).unwrap();
        assert!(dir_sddl.contains("(A;OICI;FA;;;SY)"));
        assert!(verify_protected_dacl_sddl(&dir_sddl, user_sid).is_ok());
    }

    #[test]
    fn test_sddl_verification_rejects_inheritance_and_permissive_principals() {
        let user_sid = "S-1-5-21-100-200-300-1001";
        // Missing P flag (inheritance active) -> reject
        let inherited_dacl = format!("D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{})", user_sid);
        assert!(verify_protected_dacl_sddl(&inherited_dacl, user_sid).is_err());

        // Everyone (WD) -> reject
        let everyone_sddl = format!(
            "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)(A;;FA;;;{})",
            user_sid
        );
        assert!(verify_protected_dacl_sddl(&everyone_sddl, user_sid).is_err());

        // BUILTIN\Users (BU) -> reject
        let users_sddl = format!(
            "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)(A;;FA;;;{})",
            user_sid
        );
        assert!(verify_protected_dacl_sddl(&users_sddl, user_sid).is_err());

        // Inherited ACE (ID flag) -> reject
        let inherited_ace = format!("D:P(A;ID;FA;;;SY)(A;;FA;;;{})", user_sid);
        assert!(verify_protected_dacl_sddl(&inherited_ace, user_sid).is_err());

        // SID injection check
        assert!(validate_sid_string("S-1-5-21-100)(A;;FA;;;WD").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_symlink_rejected_by_atomic_write_and_no_follow_append() {
        use std::os::unix::fs::symlink;
        let dir = format!("target/test_acl_symlink_{}", std::process::id());
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target_real = Path::new(&dir).join("victim.txt");
        fs::write(&target_real, b"keep").unwrap();
        let sym = Path::new(&dir).join("trap.log");
        symlink(&target_real, &sym).unwrap();

        assert!(open_no_follow_append(&sym, 0o600, false).is_err());
        assert!(write_restricted_atomic(&sym, b"overwrite", true, false).is_err());
        assert!(verify_secret_file_permissions(&sym).is_err());
        assert_eq!(fs::read_to_string(&target_real).unwrap(), "keep");

        let _ = fs::remove_dir_all(&dir);
    }
}

//! Folder permissions for the data directories
//! (`docs/stage2-agent-design.md` §4.1, `docs/stage2-client-design.md`
//! §4.1): only the current user and SYSTEM.
//!
//! A new folder on a non-system drive (D:) lets every signed-in user change
//! it, so another user of the computer could edit `agent.toml` (the
//! signaling address). The secrets themselves are DPAPI-protected for this
//! user either way. Stage 3's installer and service set the final
//! permissions (`docs/security.md` §5.3.1).

use std::path::Path;

#[cfg(windows)]
pub fn restrict_to_user_and_system(dir: &Path) -> std::io::Result<()> {
    windows::restrict(dir)
}

/// Other platforms: the user's own data directory is private already.
#[cfg(not(windows))]
pub fn restrict_to_user_and_system(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

/// The current user's SID as a string (`S-1-5-21-...`): the name of the
/// controller's per-user data directory (`docs/security.md` §5.3.1).
#[cfg(windows)]
pub fn current_user_sid() -> std::io::Result<String> {
    windows::user_sid()
}

#[cfg(windows)]
mod windows {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetTokenInformation, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, SetFileSecurityW, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// The current user's SID as a string (`S-1-5-21-...`).
    pub(super) fn user_sid() -> std::io::Result<String> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo handle; `token` is a
        // valid out pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let result = (|| {
            let mut len = 0u32;
            // SAFETY: a size query with a null buffer is allowed; it fails
            // with ERROR_INSUFFICIENT_BUFFER and sets `len`.
            unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len) };
            if len == 0 {
                return Err(std::io::Error::last_os_error());
            }
            // u64 elements: aligned for TOKEN_USER.
            let mut buf = vec![0u64; (len as usize).div_ceil(8)];
            // SAFETY: `buf` holds at least `len` bytes.
            let ok = unsafe {
                GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len)
            };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: the call filled `buf` with a TOKEN_USER, and `buf` is
            // 8-byte aligned.
            let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
            let mut s: *mut u16 = std::ptr::null_mut();
            // SAFETY: the SID points into `buf`, alive for this call; `s`
            // receives a LocalAlloc'd string freed below.
            if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut s) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `s` is a NUL-terminated UTF-16 string from the API.
            let text = unsafe {
                let len = (0..).take_while(|&i| *s.add(i) != 0).count();
                String::from_utf16_lossy(std::slice::from_raw_parts(s, len))
            };
            // SAFETY: allocated by ConvertSidToStringSidW with LocalAlloc.
            unsafe { LocalFree(s.cast()) };
            Ok(text)
        })();
        // SAFETY: `token` was opened above.
        unsafe { CloseHandle(token) };
        result
    }

    pub fn restrict(dir: &Path) -> std::io::Result<()> {
        let sid = user_sid()?;
        // Protected DACL (no inheritance from the parent): full control for
        // SYSTEM and this user, inherited by files and subfolders.
        let sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{sid})");
        let sddl = wide(std::ffi::OsStr::new(&sddl));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated; `sd` receives a LocalAlloc'd
        // descriptor freed below.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let path = wide(dir.as_os_str());
        // SAFETY: `path` is NUL-terminated and `sd` is a valid descriptor.
        let ok = unsafe {
            SetFileSecurityW(
                path.as_ptr(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                sd,
            )
        };
        let err = std::io::Error::last_os_error();
        // SAFETY: allocated by the conversion above.
        unsafe { LocalFree(sd) };
        if ok == 0 {
            return Err(err);
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn restricted_folder_stays_usable_for_this_user() {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("data");
            std::fs::create_dir(&dir).unwrap();
            assert!(user_sid().unwrap().starts_with("S-1-"));
            restrict(&dir).unwrap();
            std::fs::create_dir(dir.join("machine")).unwrap();
            std::fs::write(dir.join("machine").join("f"), b"x").unwrap();
            assert_eq!(std::fs::read(dir.join("machine").join("f")).unwrap(), b"x");
        }
    }
}

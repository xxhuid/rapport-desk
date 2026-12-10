//! Start with the user's sign-in (`docs/stage2-agent-design.md` §8.3):
//! `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, value
//! [`VALUE_NAME`] = `"<program path>" --autostart`. Written on every start
//! while `autostart = true` in `agent.toml`, so a moved program gets its
//! path corrected; removed when it is turned off.

/// The command line the Run entry holds.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn command_line(exe: &std::path::Path) -> String {
    format!("\"{}\" --autostart", exe.display())
}

#[cfg(windows)]
pub const VALUE_NAME: &str = "Rapport Agent";

/// Sets the Run entry to this program, or removes it.
#[cfg(windows)]
pub fn apply(on: bool) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, REG_SZ, RegDeleteKeyValueW, RegSetKeyValueW,
    };

    fn wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }
    let key = wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let name = wide(VALUE_NAME);
    let status = if on {
        let exe = std::env::current_exe()?;
        let data = wide(&command_line(&exe));
        let bytes = u32::try_from(data.len() * 2)
            .map_err(|_| std::io::Error::other("program path too long"))?;
        // SAFETY: all strings are NUL-terminated UTF-16; `data` is `bytes`
        // long and includes its terminator, as REG_SZ requires.
        unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                REG_SZ,
                data.as_ptr().cast(),
                bytes,
            )
        }
    } else {
        // SAFETY: NUL-terminated UTF-16 strings.
        let s = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr()) };
        if s == ERROR_FILE_NOT_FOUND {
            ERROR_SUCCESS
        } else {
            s
        }
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(status as i32))
    }
}

/// Other platforms get their autostart with their installers (stage 3).
#[cfg(not(windows))]
pub fn apply(_on: bool) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "autostart is only implemented on Windows so far",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_path_is_quoted() {
        assert_eq!(
            command_line(std::path::Path::new(
                "D:/Program Files/Rapport/rapport-agent.exe"
            )),
            "\"D:/Program Files/Rapport/rapport-agent.exe\" --autostart"
        );
    }
}

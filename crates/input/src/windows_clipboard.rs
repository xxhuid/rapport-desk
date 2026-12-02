//! Minimal clipboard access for the emoji fallback in text mode.
//!
//! Policy (owner decision after T1-5): we only borrow the clipboard when we
//! can give it back exactly. That means it is empty or holds *plain text
//! only* (plus content-free bookkeeping formats, see `BOOKKEEPING`).
//! Anything else (images, files, rich text with HTML/RTF) is left untouched
//! and the caller falls back to another delivery method.
//!
//! What we put on the clipboard is marked so Windows keeps it out of
//! clipboard history (Win+V) and cloud clipboard sync.

use std::time::Duration;
use windows::Win32::Foundation::{HANDLE, HGLOBAL};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, EnumClipboardFormats, GetClipboardData,
    GetClipboardFormatNameW, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};
use windows::Win32::System::Ole::{CF_LOCALE, CF_OEMTEXT, CF_TEXT, CF_UNICODETEXT};
use windows::core::w;

/// What was on the clipboard before we borrowed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Saved {
    Empty,
    Text(String),
}

/// Opens the clipboard, retrying briefly: another program may hold it.
struct Open;

impl Open {
    fn new() -> Option<Self> {
        for _ in 0..10 {
            // SAFETY: no owner window; paired with CloseClipboard in Drop.
            if unsafe { OpenClipboard(None) }.is_ok() {
                return Some(Open);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        None
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        // SAFETY: we opened it in `new`.
        let _ = unsafe { CloseClipboard() };
    }
}

/// Returns the current content if (and only if) we can restore it exactly.
pub(crate) fn save_if_plain_text() -> Option<Saved> {
    let _open = Open::new()?;
    let plain = [CF_UNICODETEXT.0, CF_TEXT.0, CF_OEMTEXT.0, CF_LOCALE.0].map(u32::from);
    let mut format = 0u32;
    let mut has_text = false;
    loop {
        // SAFETY: clipboard is open; 0 ends the enumeration.
        format = unsafe { EnumClipboardFormats(format) };
        if format == 0 {
            break;
        }
        if plain.contains(&format) {
            has_text = true;
        } else if !is_bookkeeping(format) {
            return None; // images, files, rich text, private formats
        }
    }
    if !has_text {
        return Some(Saved::Empty);
    }
    read_unicode_text().map(Saved::Text)
}

/// Registered formats that carry no user content: OLE plumbing that Windows
/// adds to every OLE copy (seen next to plain text from Notepad, T1-5), and
/// clipboard-history / cloud markers. Restoring the text without them loses
/// nothing the user can see or paste.
const BOOKKEEPING: [&str; 6] = [
    "DataObject",
    "Ole Private Data",
    "CanIncludeInClipboardHistory",
    "CanUploadToCloudClipboard",
    "ExcludeClipboardContentFromMonitorProcessing",
    "Clipboard Viewer Ignore",
];

/// Windows Information Protection tag. Empty on unmanaged PCs (T1-5); on a
/// managed PC it names the enterprise identity, and dropping it on restore
/// would sidestep the company's data-protection policy, so a non-empty tag
/// makes the clipboard non-restorable.
const WIP_TAG: &str = "EnterpriseDataProtectionId";

/// Must be called while the clipboard is open (during enumeration).
fn is_bookkeeping(format: u32) -> bool {
    let mut buf = [0u16; 64];
    // SAFETY: buffer of 64 units; returns the name length (0 for standard formats).
    let n = unsafe { GetClipboardFormatNameW(format, &mut buf) };
    let n = usize::try_from(n).unwrap_or(0).min(buf.len());
    if n == 0 {
        return false;
    }
    let name = String::from_utf16_lossy(&buf[..n]);
    if name == WIP_TAG {
        return format_is_empty(format);
    }
    BOOKKEEPING.contains(&name.as_str())
}

/// True if the format's data is absent or consists only of zero bytes.
fn format_is_empty(format: u32) -> bool {
    // SAFETY: clipboard is open; we only read within GlobalSize bytes and
    // unlock before returning.
    unsafe {
        let Ok(h) = GetClipboardData(format) else {
            return true;
        };
        let g = HGLOBAL(h.0);
        let size = GlobalSize(g);
        if size == 0 {
            return true;
        }
        let p = GlobalLock(g) as *const u8;
        if p.is_null() {
            return false;
        }
        let empty = std::slice::from_raw_parts(p, size).iter().all(|b| *b == 0);
        let _ = GlobalUnlock(g);
        empty
    }
}

/// Reads CF_UNICODETEXT; the clipboard must already be open.
fn read_unicode_text() -> Option<String> {
    // SAFETY: clipboard is open; the handle stays valid until it is closed;
    // the text is NUL-terminated UTF-16.
    unsafe {
        let h = GetClipboardData(u32::from(CF_UNICODETEXT.0)).ok()?;
        let g = HGLOBAL(h.0);
        let p = GlobalLock(g) as *const u16;
        if p.is_null() {
            return None;
        }
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
        let _ = GlobalUnlock(g);
        Some(s)
    }
}

/// Puts `text` on the clipboard, excluded from history and cloud sync.
pub(crate) fn set_text(text: &str) -> bool {
    let Some(_open) = Open::new() else {
        return false;
    };
    // SAFETY: clipboard is open; ownership of each allocation passes to the
    // clipboard when SetClipboardData succeeds.
    unsafe {
        if EmptyClipboard().is_err() {
            return false;
        }
        let ok = put_utf16(u32::from(CF_UNICODETEXT.0), text);
        // Documented opt-out formats; their presence is what matters.
        let exclude = RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing"));
        let history = RegisterClipboardFormatW(w!("CanIncludeInClipboardHistory"));
        let cloud = RegisterClipboardFormatW(w!("CanUploadToCloudClipboard"));
        put_bytes(exclude, &[0]);
        put_bytes(history, &0u32.to_le_bytes());
        put_bytes(cloud, &0u32.to_le_bytes());
        ok
    }
}

/// Restores what [`save_if_plain_text`] returned.
pub(crate) fn restore(saved: &Saved) {
    match saved {
        Saved::Text(t) => {
            let _ = set_text(t);
        }
        Saved::Empty => {
            if let Some(_open) = Open::new() {
                // SAFETY: clipboard is open.
                let _ = unsafe { EmptyClipboard() };
            }
        }
    }
}

/// # Safety
/// The clipboard must be open and emptied by this process.
unsafe fn put_utf16(format: u32, text: &str) -> bool {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes: Vec<u8> = wide.iter().flat_map(|u| u.to_le_bytes()).collect();
    // SAFETY: forwarded from the caller's contract.
    unsafe { put_bytes(format, &bytes) }
}

/// # Safety
/// The clipboard must be open and emptied by this process.
unsafe fn put_bytes(format: u32, bytes: &[u8]) -> bool {
    if format == 0 {
        return false;
    }
    // SAFETY: allocate, copy, hand over to the clipboard.
    unsafe {
        let Ok(mem) = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1)) else {
            return false;
        };
        let p = GlobalLock(mem) as *mut u8;
        if p.is_null() {
            return false;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
        let _ = GlobalUnlock(mem);
        SetClipboardData(format, Some(HANDLE(mem.0))).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Touches the real clipboard (restoring it), so it is opt-in:
    /// `cargo test -p rapport-input -- --ignored clipboard`.
    #[test]
    #[ignore = "uses the real clipboard"]
    fn clipboard_round_trip_restores_plain_text() {
        let Some(before) = save_if_plain_text() else {
            eprintln!("clipboard holds non-text content: skipped (and left untouched)");
            return;
        };
        assert!(set_text("rapport 🙂 test"));
        let _open = Open::new().expect("open clipboard");
        assert_eq!(read_unicode_text().as_deref(), Some("rapport 🙂 test"));
        drop(_open);
        restore(&before);
        assert_eq!(save_if_plain_text(), Some(before));
    }
}

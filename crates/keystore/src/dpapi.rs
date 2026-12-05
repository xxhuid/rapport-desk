//! Windows DPAPI protector (`CryptProtectData` / `CryptUnprotectData`).

use zeroize::{Zeroize, Zeroizing};

use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    CryptUnprotectData,
};

use crate::{KeystoreError, Protector, Result, scope};

pub(crate) struct Dpapi {
    machine: bool,
}

impl Dpapi {
    pub(crate) fn user() -> Self {
        Self { machine: false }
    }

    fn flags(&self) -> u32 {
        if self.machine {
            CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE
        } else {
            CRYPTPROTECT_UI_FORBIDDEN
        }
    }
}

fn blob_in(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB> {
    Ok(CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len()).map_err(|_| KeystoreError::Platform(0))?,
        // DPAPI only reads input blobs.
        pbData: data.as_ptr().cast_mut(),
    })
}

/// Copies a DPAPI output blob, wipes it (it may be plaintext) and frees it.
///
/// # Safety
/// `out` must have been filled by a successful `CryptProtectData` or
/// `CryptUnprotectData` call and not freed yet.
unsafe fn take_output(out: CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
    if out.pbData.is_null() {
        return Zeroizing::new(Vec::new());
    }
    // SAFETY: on success DPAPI returns a LocalAlloc'd buffer of exactly
    // `cbData` bytes that we own until `LocalFree`.
    let slice = unsafe { std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize) };
    let copy = Zeroizing::new(slice.to_vec());
    slice.zeroize();
    // SAFETY: the buffer came from DPAPI (LocalAlloc) and is freed once.
    unsafe { LocalFree(out.pbData.cast()) };
    copy
}

impl Protector for Dpapi {
    fn scope(&self) -> u8 {
        if self.machine {
            scope::DPAPI_MACHINE
        } else {
            scope::DPAPI_USER
        }
    }

    fn protect(&self, plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>> {
        let input = blob_in(plaintext)?;
        let ent = blob_in(entropy)?;
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: all pointers refer to live locals/slices for the duration
        // of the call; optional parameters are null.
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                &ent,
                std::ptr::null(),
                std::ptr::null(),
                self.flags(),
                &mut out,
            )
        };
        if ok == 0 {
            // SAFETY: plain Win32 call.
            return Err(KeystoreError::Platform(unsafe { GetLastError() }));
        }
        // SAFETY: `out` was filled by the successful call above.
        let blob = unsafe { take_output(out) };
        Ok(blob.to_vec())
    }

    fn unprotect(&self, blob: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let input = blob_in(blob)?;
        let ent = blob_in(entropy)?;
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: as in `protect`; the description out-parameter is null.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                &ent,
                std::ptr::null(),
                std::ptr::null(),
                self.flags(),
                &mut out,
            )
        };
        if ok == 0 {
            // SAFETY: plain Win32 call.
            return Err(KeystoreError::Platform(unsafe { GetLastError() }));
        }
        // SAFETY: `out` was filled by the successful call above.
        Ok(unsafe { take_output(out) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FileStore, KeystoreError, SecretName, SecretStore};

    #[test]
    fn dpapi_round_trip_and_entropy_binding() {
        let d = Dpapi::user();
        let blob = d.protect(b"hello", b"e1").unwrap();
        assert!(!blob.windows(5).any(|w| w == b"hello"));
        assert_eq!(&**d.unprotect(&blob, b"e1").unwrap(), b"hello");
        assert!(d.unprotect(&blob, b"e2").is_err());
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(d.unprotect(&tampered, b"e1").is_err());
    }

    #[test]
    fn current_user_file_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::for_current_user(dir.path()).unwrap();
        store.store(SecretName::DeviceKey, &[7u8; 32]).unwrap();
        assert_eq!(
            &**store.load(SecretName::DeviceKey).unwrap().unwrap(),
            &[7u8; 32]
        );
        std::fs::copy(
            dir.path().join("device-key.bin"),
            dir.path().join("controller-key.bin"),
        )
        .unwrap();
        assert!(matches!(
            store.load(SecretName::ControllerKey),
            Err(KeystoreError::Corrupt(_))
        ));
    }
}

use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    CryptUnprotectData,
};
use windows::core::w;

use crate::{CaptureError, KeyWrap};

const ENTROPY: &[u8] = b"svka capture data key";

#[derive(Clone, Copy, Debug, Default)]
pub struct Dpapi {
    pub local_machine: bool,
}

fn blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(bytes.len()).unwrap_or(0),
        pbData: bytes.as_ptr().cast_mut(),
    }
}

fn take(output: &CRYPT_INTEGER_BLOB) -> Vec<u8> {
    let length = usize::try_from(output.cbData).unwrap_or(0);
    let bytes = if output.pbData.is_null() || length == 0 {
        Vec::new()
    } else {
        unsafe { core::slice::from_raw_parts(output.pbData, length) }.to_vec()
    };
    if !output.pbData.is_null() {
        let _ = unsafe { LocalFree(Some(HLOCAL(output.pbData.cast()))) };
    }
    bytes
}

impl KeyWrap for Dpapi {
    fn wrap(&self, key: &[u8; 32]) -> Result<Vec<u8>, CaptureError> {
        let input = blob(key);
        let entropy = blob(ENTROPY);
        let mut output = CRYPT_INTEGER_BLOB::default();
        let flags = if self.local_machine {
            CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE
        } else {
            CRYPTPROTECT_UI_FORBIDDEN
        };
        unsafe {
            CryptProtectData(
                &raw const input,
                w!("svka capture"),
                Some(&raw const entropy),
                None,
                None,
                flags,
                &raw mut output,
            )
        }
        .map_err(|error| CaptureError::Key(format!("DPAPI protect failed: {error}")))?;
        Ok(take(&output))
    }

    fn unwrap_key(&self, wrapped: &[u8]) -> Result<[u8; 32], CaptureError> {
        let input = blob(wrapped);
        let entropy = blob(ENTROPY);
        let mut output = CRYPT_INTEGER_BLOB::default();
        unsafe {
            CryptUnprotectData(
                &raw const input,
                None,
                Some(&raw const entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut output,
            )
        }
        .map_err(|error| CaptureError::Key(format!("DPAPI unprotect failed: {error}")))?;
        let bytes = take(&output);
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| CaptureError::Key(format!("unwrapped key is {} bytes", bytes.len())))
    }
}

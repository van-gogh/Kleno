// SPDX-License-Identifier: GPL-3.0-or-later
use super::{
    engine::{Raw, Store},
    *,
};
use std::io::Write;
use windows::{
    Win32::{
        Foundation::{HLOCAL, LocalFree},
        Security::Cryptography::*,
    },
    core::PCWSTR,
};
use winreg::{RegKey, RegValue, enums::*};

pub(super) struct Native<'a>(RegKey, &'a str);
pub(super) fn open(t: &Target) -> Result<Native<'_>> {
    let (sid, elevated) = crate::elevated_gate::account()?;
    if sid != t.sid || elevated {
        return Err(Error::Denied);
    }
    let view = match t.view {
        32 => KEY_WOW64_32KEY,
        64 => KEY_WOW64_64KEY,
        _ => return Err(Error::Denied),
    };
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(KEY, KEY_QUERY_VALUE | KEY_SET_VALUE | view)?;
    Ok(Native(key, &t.name))
}

pub(super) fn persist(file: &mut File, data: &[u8]) -> Result<()> {
    use std::io::Seek;
    if file.metadata()?.len() != 0 || file.stream_position()? != 0 {
        return Err(Error::Conflict);
    }
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

impl Store for Native<'_> {
    fn read(&self) -> Result<Raw> {
        match self.0.get_raw_value(self.1) {
            Ok(v) if v.vtype == REG_DWORD => {
                Ok(Some(v.bytes.try_into().map_err(|_| Error::Denied)?))
            }
            Ok(_) => Err(Error::Denied),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    fn write(&mut self, v: Raw) -> Result<()> {
        if let Some(bytes) = v {
            self.0.set_raw_value(
                self.1,
                &RegValue {
                    vtype: REG_DWORD,
                    bytes: bytes.to_vec(),
                },
            )?;
        } else if self.read()?.is_some() {
            self.0.delete_value(self.1)?;
        }
        Ok(())
    }
    fn crypt(&self, input: &[u8], seal: bool) -> Result<Vec<u8>> {
        let blob = CRYPT_INTEGER_BLOB {
            cbData: input.len().try_into().map_err(|_| Error::Denied)?,
            pbData: input.as_ptr().cast_mut(),
        };
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: borrowed input is read only, DPAPI allocates output synchronously.
        // Copy before freeing its LocalAlloc buffer, never persist plaintext alongside it.
        unsafe {
            if seal {
                CryptProtectData(
                    &blob,
                    PCWSTR::null(),
                    None,
                    None,
                    None,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out,
                )?
            } else {
                CryptUnprotectData(
                    &blob,
                    None,
                    None,
                    None,
                    None,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out,
                )?
            }
            if out.pbData.is_null() {
                return Err(Error::Denied);
            }
            let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            let _ = LocalFree(HLOCAL(out.pbData.cast()));
            Ok(bytes)
        }
    }
}

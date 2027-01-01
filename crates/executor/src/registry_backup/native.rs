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

pub(super) struct Native<'a>(RegKey, &'a str, &'a str);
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
    Ok(Native(key, &t.name, KEY))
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
    fn key(&self) -> &str {
        self.2
    }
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

#[test]
#[ignore = "only on the disposable GitHub-hosted Windows guest"]
fn guest_registry() -> Result<()> {
    let root = crate::require_guest();
    let path = format!(r"Software\{}", root.file_name().unwrap().to_str().unwrap());
    assert!(path.starts_with(r"Software\KlenoCiSandbox-"));
    let target = Target {
        sid: crate::elevated_gate::account()?.0,
        view: 64,
        name: "ShowTaskViewButton".into(),
    };
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, disposition) =
        hkcu.create_subkey_with_flags(&path, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY)?;
    assert!(matches!(disposition, REG_CREATED_NEW_KEY));
    let mut db = Native(key, &target.name, &path);
    let backup = root.join("before.json");
    let old = Some(0x12345678u32.to_le_bytes());
    db.write(old)?;
    change(&mut db, &target, Some(true), |data, _| {
        assert_eq!(serde_json::from_slice::<Value>(data)?["key"], path);
        persist(&mut File::create_new(&backup)?, data)
    })?;
    let data = std::fs::read(backup)?;
    assert_eq!(db.read()?, Some(1u32.to_le_bytes()));
    db.write(Some(2u32.to_le_bytes()))?;
    assert!(matches!(
        restore(&mut db, &target, &data),
        Err(Error::Conflict)
    ));
    assert_eq!(db.read()?, Some(2u32.to_le_bytes()));
    db.write(Some(1u32.to_le_bytes()))?;
    restore(&mut db, &target, &data)?;
    assert_eq!(db.read()?, old);
    drop(db);
    hkcu.delete_subkey_with_flags(path, KEY_WOW64_64KEY)?;
    Ok(())
}

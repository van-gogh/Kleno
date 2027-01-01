// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{Error, Request, Result};
use kleno_domain::Reversibility;
#[cfg(any(test, all(windows, feature = "full-write")))]
use serde_json::{Value, json};
use std::fs::File;

#[cfg(all(windows, feature = "full-write"))]
mod native;

pub const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
pub struct Target {
    pub sid: Vec<u8>,
    pub view: u32,
    pub name: String,
}
impl Target {
    fn private(&self) -> Result<bool> {
        if !matches!(self.view, 32 | 64) || self.sid.is_empty() {
            return Err(Error::Denied);
        }
        match self.name.as_str() {
            "ShowTaskViewButton" => Ok(false),
            "Start_TrackDocs" => Ok(true),
            _ => Err(Error::Denied),
        }
    }
    fn validate(&self, req: &Request) -> Result<()> {
        if req.check(Reversibility::RegistryBackup)? != format!(r"HKCU\{KEY}") {
            return Err(Error::Denied);
        }
        self.private()?;
        Ok(())
    }
}

/// Outputs must be fresh, backend-owned files in the private backup store.
pub fn modify(
    req: &Request,
    target: &Target,
    after: Option<bool>,
    backup: &mut File,
    reg: Option<&mut File>,
) -> Result<()> {
    target.validate(req)?;
    #[cfg(all(windows, feature = "full-write"))]
    {
        let mut db = native::open(target)?;
        change(&mut db, target, after, |data, export| {
            native::persist(backup, data)?;
            if let (Some(out), Some(bytes)) = (reg, export) {
                native::persist(out, &bytes)?
            }
            Ok(())
        })
    }
    #[cfg(not(all(windows, feature = "full-write")))]
    {
        let _ = (after, backup, reg);
        Err(Error::ReadOnlyHostBlocked)
    }
}
pub fn rollback(req: &Request, target: &Target, data: &[u8]) -> Result<()> {
    target.validate(req)?;
    #[cfg(all(windows, feature = "full-write"))]
    {
        restore(&mut native::open(target)?, target, data)
    }
    #[cfg(not(all(windows, feature = "full-write")))]
    {
        let _ = data;
        Err(Error::ReadOnlyHostBlocked)
    }
}

#[cfg(any(test, all(windows, feature = "full-write")))]
mod engine {
    use super::*;
    pub(super) type Raw = Option<[u8; 4]>;
    pub(super) trait Store {
        fn key(&self) -> &str;
        fn read(&self) -> Result<Raw>;
        fn write(&mut self, value: Raw) -> Result<()>;
        fn crypt(&self, input: &[u8], seal: bool) -> Result<Vec<u8>>;
    }

    fn state(raw: Raw) -> Value {
        json!({"exists":raw.is_some(),"type":raw.map(|_|4),"bytes":raw})
    }
    fn record(key: &str, t: &Target, before: Raw, after: Raw) -> Value {
        json!({"sid":t.sid,"hive":"HKCU","view":t.view,"key":key,"name":t.name,
    "before":state(before),"after":state(after)})
    }

    fn export(key: &str, t: &Target, raw: Raw) -> Vec<u8> {
        let value = raw
            .map(|bytes| format!("dword:{:08x}", u32::from_le_bytes(bytes)))
            .unwrap_or_else(|| "-".into());
        format!("\u{feff}Windows Registry Editor Version 5.00\r\n\r\n; Restore only as SID (binary hex) {:02x?}, use reg import with /reg:{}\r\n[HKEY_CURRENT_USER\\{key}]\r\n\"{}\"={value}\r\n",t.sid,t.view,t.name)
        .encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn compare_write(db: &mut impl Store, expected: Raw, value: Raw) -> Result<()> {
        if db.read()? != expected {
            return Err(Error::Conflict);
        }
        db.write(value)?;
        if db.read()? != value {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub(super) fn change(
        db: &mut impl Store,
        t: &Target,
        value: Option<bool>,
        persist: impl FnOnce(&[u8], Option<Vec<u8>>) -> Result<()>,
    ) -> Result<()> {
        let private = t.private()?;
        let before = db.read()?;
        let after = value.map(|v| u32::from(v).to_le_bytes());
        let data = serde_json::to_vec(&record(db.key(), t, before, after))?;
        if private {
            let sealed = db.crypt(&data, true)?;
            persist(&serde_json::to_vec(&json!({"dpapi":sealed}))?, None)?;
        } else {
            persist(&data, Some(export(db.key(), t, before)))?;
        }
        compare_write(db, before, after)
    }

    pub(super) fn restore(db: &mut impl Store, t: &Target, bytes: &[u8]) -> Result<()> {
        let mut data: Value = serde_json::from_slice(bytes)?;
        if t.private()? {
            let sealed: Vec<u8> = serde_json::from_value(data["dpapi"].take())?;
            data = serde_json::from_slice(&db.crypt(&sealed, false)?)?;
        }
        let before: Raw = serde_json::from_value(data["before"]["bytes"].clone())?;
        let after: Raw = serde_json::from_value(data["after"]["bytes"].clone())?;
        if data != record(db.key(), t, before, after) {
            return Err(Error::Conflict);
        }
        compare_write(db, after, before)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        struct Memory(Raw);
        impl Store for Memory {
            fn key(&self) -> &str {
                KEY
            }
            fn read(&self) -> Result<Raw> {
                Ok(self.0)
            }
            fn write(&mut self, value: Raw) -> Result<()> {
                self.0 = value;
                Ok(())
            }
            fn crypt(&self, b: &[u8], _: bool) -> Result<Vec<u8>> {
                Ok(b.iter().rev().copied().collect())
            }
        }
        #[test]
        fn rollback_is_exact_and_conditional() {
            for old in [None, Some([7, 8, 9, 10])] {
                for name in ["ShowTaskViewButton", "Start_TrackDocs"] {
                    let mut t = Target {
                        sid: vec![1],
                        view: 64,
                        name: name.into(),
                    };
                    let mut db = Memory(old);
                    let mut data = vec![];
                    change(&mut db, &t, Some(true), |d, reg| {
                        data = d.to_vec();
                        if t.private()? {
                            assert!(reg.is_none());
                            assert!(!String::from_utf8_lossy(d).contains("before"));
                        } else {
                            assert!(reg.unwrap().starts_with(&[255, 254]))
                        }
                        Ok(())
                    })
                    .unwrap();
                    db.0 = Some([2; 4]);
                    assert!(restore(&mut db, &t, &data).is_err());
                    assert_eq!(db.0, Some([2; 4]));
                    db.0 = Some(1u32.to_le_bytes());
                    t.view = 32;
                    assert!(restore(&mut db, &t, &data).is_err());
                    t.view = 64;
                    restore(&mut db, &t, &data).unwrap();
                    assert_eq!(db.0, old);
                    assert!(change(&mut db, &t, None, |_, _| Err(Error::Denied)).is_err());
                    assert_eq!(db.0, old);
                    t.name = "Password".into();
                    assert!(change(&mut db, &t, None, |_, _| panic!()).is_err());
                }
            }
        }
    }
}
#[cfg(all(windows, feature = "full-write"))]
use engine::{change, restore};

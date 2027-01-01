// SPDX-License-Identifier: GPL-3.0-or-later
pub use super::native::random;
use super::{native::*, *};
use crate::{Error, Result, permit::SessionPermit, quarantine::ntfs::*};
use std::{
    fs::File,
    path::{Path, PathBuf},
};
pub struct Profile {
    root: PathBuf,
    _pins: Vec<File>,
}
impl Profile {
    pub fn exclusive(&self, p: &SessionPermit) -> Result<File> {
        p.check(ActionKind::SettingsSave)?;
        let path = self.root.join("transactions");
        let _dir = mkdir(&path)?;
        lock(&path)
    }
    pub fn private_parent(path: &Path) -> Result<()> {
        let pins = chain(path)?;
        private(pins.last().ok_or(Error::Denied)?)
    }
    pub fn register(
        p: &SessionPermit,
        parent: &FileProof,
        kind: &str,
        id: &CandidateId,
    ) -> Result<Value> {
        p.check(ActionKind::SettingsSave)?;
        let path = &parent.final_path;
        let pins = chain(path)?;
        let f = pins.last().ok_or(Error::Denied)?;
        private(f)?;
        let actual = snapshot(f)?.identity;
        if actual.volume != parent.volume_serial || actual.id != parent.file_id {
            return Err(Error::Conflict);
        }
        let base = path.join("Kleno");
        let _dir = mkdir(&base)?;
        let root = base.join(match kind {
            "vault" => "Quarantine",
            "backup" => "RegistryBackups",
            _ => return Err(Error::Denied),
        });
        let handle = mkdir(&root)?;
        let i = snapshot(&handle)?.identity;
        Ok(
            json!({"id":id,"path":text(&root)?,"kind":kind,"sid":sid_string()?,"volume":i.volume.to_string(),"fileId":format!("{:032x}",u128::from_le_bytes(i.id)),"retired":false}),
        )
    }
    /// Only offered before a packaged, unrestricted host starts. Never reconstruct a missing registry.
    pub fn repair(&self, confirm: impl FnOnce() -> bool) -> Result<()> {
        let path = self.root.join("settings.json");
        let bytes = read(&path, 1 << 20)?;
        if decode(&bytes) != Err(CorruptionState::Corrupt) || crate::elevated_gate::account()?.1 {
            return Err(Error::Denied);
        }
        let registry = read(&self.root.join("stores.json"), 1 << 20)?;
        let stores: Value = serde_json::from_slice(&registry)?;
        validate_stores(&stores).map_err(|_| Error::Denied)?;
        let mut defaults = SettingsV1::default();
        verify(&defaults, &stores)?;
        if !confirm() {
            return Err(Error::Denied);
        }
        let _lock = lock(&self.root)?;
        if bytes != read(&path, 1 << 20)?
            || registry != read(&self.root.join("stores.json"), 1 << 20)?
        {
            return Err(Error::Conflict);
        }
        create(&self.root.join(format!("{}.damaged", random()?)), &bytes)?;
        defaults.general.read_only = true;
        atomic(&path, &serde_json::to_vec(&defaults)?)
    }
    pub fn open() -> Result<Self> {
        Self::at(local()?, false)
    }
    pub fn initialize(p: &SessionPermit) -> Result<Self> {
        p.check(ActionKind::SettingsSave)?;
        Self::at(local()?, true)
    }
    pub(crate) fn at(root: PathBuf, init: bool) -> Result<Self> {
        let mut pins = chain(root.parent().ok_or(Error::Denied)?)?;
        let f = if init {
            mkdir(&root)?
        } else {
            open(text(&root)?, true, true)?
        };
        private(&f)?;
        pins.push(f);
        let profile = Self { root, _pins: pins };
        if init {
            let _lock = lock(&profile.root)?;
            if std::fs::read_dir(&profile.root)?
                .all(|x| x.is_ok_and(|e| e.file_name() == ".writer"))
            {
                atomic(
                    &profile.root.join("stores.json"),
                    &serde_json::to_vec(&empty_stores())?,
                )?;
                atomic(
                    &profile.root.join("settings.json"),
                    &serde_json::to_vec(&SettingsV1::default())?,
                )?;
            }
        }
        Ok(profile)
    }
    pub fn load(&self) -> std::result::Result<(SettingsV1, Value), CorruptionState> {
        let bad = |_| CorruptionState::Corrupt;
        let s = decode(&read(&self.root.join("settings.json"), 1 << 20).map_err(bad)?)?;
        let bytes = read(&self.root.join("stores.json"), 1 << 20).map_err(bad)?;
        let stores: Value = serde_json::from_slice(&bytes).map_err(|_| CorruptionState::Corrupt)?;
        // Registry documents are written in canonical form. A duplicate key cannot round-trip.
        if serde_json::to_vec(&stores).map_err(|_| CorruptionState::Corrupt)? != bytes {
            return Err(CorruptionState::Corrupt);
        }
        validate_stores(&stores)?;
        verify(&s, &stores).map_err(bad)?;
        Ok((s, stores))
    }
    pub fn save(&self, p: &SessionPermit, next: &SettingsV1) -> Result<()> {
        p.check(ActionKind::SettingsSave)?;
        let _lock = lock(&self.root)?;
        let (old, stores) = self.load().map_err(|_| Error::Denied)?;
        if old.general.read_only || p.revision() != old.revision {
            return Err(Error::Denied);
        }
        verify(next, &stores)?;
        self.replace(old.revision, next)
    }
    fn replace(&self, revision: u32, next: &SettingsV1) -> Result<()> {
        let bytes = serde_json::to_vec(next)?;
        if revision.checked_add(1) != Some(next.revision) || decode(&bytes).is_err() {
            return Err(Error::Conflict);
        }
        atomic(&self.root.join("settings.json"), &bytes)
    }
    pub fn exit_next_start(
        &self,
        mode: WriteMode,
        revision: u32,
        confirm: impl FnOnce() -> bool,
    ) -> Result<()> {
        if mode != WriteMode::ReadOnlyPreference || !confirm() || crate::elevated_gate::account()?.1
        {
            return Err(Error::Denied);
        }
        let _lock = lock(&self.root)?;
        let (mut s, _) = self.load().map_err(|_| Error::Denied)?;
        if !s.general.read_only || revision != s.revision {
            return Err(Error::Conflict);
        }
        s.general.read_only = false;
        s.revision = revision.checked_add(1).ok_or(Error::Denied)?;
        self.replace(revision, &s)
    }
    pub fn save_stores(&self, p: &SessionPermit, next: &Value) -> Result<()> {
        p.check(ActionKind::SettingsSave)?;
        let _lock = lock(&self.root)?;
        let (s, old) = self.load().map_err(|_| Error::Denied)?;
        validate_stores(next).map_err(|_| Error::Denied)?;
        if s.general.read_only
            || s.revision != p.revision()
            || next["revision"].as_u64() != old["revision"].as_u64().and_then(|n| n.checked_add(1))
        {
            return Err(Error::Conflict);
        }
        for r in old["roots"].as_array().ok_or(Error::Denied)? {
            if !next["roots"]
                .as_array()
                .ok_or(Error::Denied)?
                .iter()
                .any(|n| {
                    let mut copy = r.clone();
                    copy["retired"] = json!(true);
                    n == r || n == &copy
                })
            {
                return Err(Error::Denied);
            }
        }
        verify(&s, next)?;
        let bytes = serde_json::to_vec(next)?;
        if bytes.len() > 1 << 20 {
            return Err(Error::Denied);
        }
        atomic(&self.root.join("stores.json"), &bytes)
    }
    pub fn audit(&self, q: &AuditQuery) -> Result<AuditPage> {
        audit::query(&self.root, q)
    }
    pub fn log(&self, p: &SessionPermit, row: AuditEntryView) -> Result<()> {
        p.check(row.action)?;
        let _lock = lock(&self.root)?;
        let (s, _) = self.load().map_err(|_| Error::Denied)?;
        if s.revision != p.revision() || s.general.read_only {
            return Err(Error::Denied);
        }
        audit::append(&self.root, row, s.audit)
    }
}
fn verify(s: &SettingsV1, stores: &Value) -> Result<()> {
    let roots = stores["roots"].as_array().ok_or(Error::Denied)?;
    for r in roots {
        let path = Path::new(r["path"].as_str().ok_or(Error::Denied)?);
        let pins = chain(path)?;
        let f = pins.last().ok_or(Error::Denied)?;
        private(f)?;
        let i = snapshot(f)?.identity;
        let suffix = if r["kind"] == "vault" {
            r"Kleno\Quarantine"
        } else {
            r"Kleno\RegistryBackups"
        };
        if !path.ends_with(suffix)
            || r["sid"] != sid_string()?
            || r["volume"].as_str().and_then(|v| v.parse::<u64>().ok()) != Some(i.volume)
            || r["fileId"] != format!("{:032x}", u128::from_le_bytes(i.id))
        {
            return Err(Error::Conflict);
        }
    }
    let exists = |id: &CandidateId, kind: &str| {
        roots
            .iter()
            .any(|r| r["id"] == id.0 && r["kind"] == kind && r["retired"] == false)
    };
    if s.backup.root.0 != "local" && !exists(&s.backup.root, "backup")
        || s.quarantine
            .volume_overrides
            .iter()
            .any(|v| !exists(&v.store_id, "vault"))
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

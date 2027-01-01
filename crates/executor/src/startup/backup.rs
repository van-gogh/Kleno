// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{
    Error, Result, permit::SessionPermit, quarantine::ntfs::private,
    registry_backup::native::crypt, store::native::*,
};
use kleno_domain::*;
use serde_json::{Value, json};
use std::{
    fs::File,
    path::{Path, PathBuf},
};
pub struct Backups {
    pub(super) root: PathBuf,
    _pins: Vec<File>,
}
pub(super) fn target(f: &FileProof) -> Result<Value> {
    let path = text(&f.final_path)?;
    if !path.to_lowercase().ends_with(".exe")
        || path.to_lowercase().split('\\').any(|c| {
            matches!(
                c,
                "windows" | "windowsapps" | "wsl.exe" | "programdata" | "lxss" | "system32"
            )
        })
    {
        return Err(Error::Denied);
    }
    Ok(
        json!({"path":path,"volume":f.volume_serial,"id":f.file_id,"parent":f.parent_id,"size":f.logical_bytes,"modified":f.modified_filetime}),
    )
}
impl Backups {
    pub fn initialize(p: &SessionPermit, parent: Option<&Path>) -> Result<Self> {
        if p.check(ActionKind::StartupRunToggle).is_err() {
            p.check(ActionKind::StartupTaskToggle)?
        }
        let local = local()?;
        let base = parent.or(local.parent()).ok_or(Error::Denied)?;
        let pins = chain(base)?;
        if parent.is_some() {
            private(pins.last().ok_or(Error::Denied)?)?
        }
        let root = base.join("Kleno");
        let _top = mkdir(&root)?;
        let dir = root.join("RegistryBackups");
        let _dir = mkdir(&dir)?;
        Self::open(&dir)
    }
    pub fn open(path: &Path) -> Result<Self> {
        if !path.ends_with(r"Kleno\RegistryBackups") {
            return Err(Error::Denied);
        }
        let pins = chain(path)?;
        private(pins.last().ok_or(Error::Denied)?)?;
        Ok(Self {
            root: path.into(),
            _pins: pins,
        })
    }
    pub(super) fn save(
        &self,
        id: &str,
        kind: StartupProofKind,
        before: &Value,
        f: &FileProof,
    ) -> Result<()> {
        let v = json!({"schema":1,"id":id,"kind":kind,"before":before,"sid":sid_string()?,"created":super::now()?,"target":target(f)?,"state":"intent"});
        let path = self.root.join(format!("{id}.bak"));
        create(&path, &crypt(&serde_json::to_vec(&v)?, true)?)?;
        if self.load(id)? != v {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub(super) fn load(&self, id: &str) -> Result<Value> {
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Denied);
        }
        let v: Value = serde_json::from_slice(&crypt(
            &read(&self.root.join(format!("{id}.bak")), 4 << 20)?,
            false,
        )?)?;
        if v["schema"] != 1 || v["sid"] != sid_string()? || v["id"] != id {
            return Err(Error::Conflict);
        }
        Ok(v)
    }
    pub(super) fn mark(&self, id: &str, state: &str) -> Result<()> {
        let mut v = self.load(id)?;
        v["state"] = json!(state);
        atomic(
            &self.root.join(format!("{id}.bak")),
            &crypt(&serde_json::to_vec(&v)?, true)?,
        )
    }
    pub(super) fn rollback(
        &self,
        plan: &RollbackPlan,
        kind: StartupProofKind,
        f: &FileProof,
    ) -> Result<Value> {
        let [id] = plan.ids() else {
            return Err(Error::Denied);
        };
        let v = self.load(&id.0)?;
        if v["state"] != "applied" || v["kind"] != json!(kind) || v["target"] != target(f)? {
            return Err(Error::Conflict);
        }
        Ok(v)
    }
    pub fn path(&self, id: &CandidateId) -> Result<String> {
        self.load(&id.0)?["target"]["path"]
            .as_str()
            .map(str::to_owned)
            .ok_or(Error::Denied)
    }
    pub fn verified_key(&self, id: &CandidateId, f: &FileProof) -> Result<String> {
        let v = self.load(&id.0)?;
        if v["target"] != target(f)? || v["state"] != "applied" {
            return Err(Error::Conflict);
        }
        let before = &v["before"];
        let key = match serde_json::from_value(v["kind"].clone())? {
            StartupProofKind::Run => super::run::absent(before)?,
            StartupProofKind::Task => super::task::disabled(before, f)?,
            _ => return Err(Error::Denied),
        };
        Ok(key)
    }
    pub fn list(&self) -> Result<Vec<RegistryBackupView>> {
        let mut result = vec![];
        for entry in std::fs::read_dir(&self.root)? {
            let path = entry?.path();
            if path.extension().is_none_or(|e| e != "bak") {
                continue;
            }
            let id = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or(Error::Denied)?;
            let v = self.load(id)?;
            result.push(RegistryBackupView {
                id: CandidateId(id.into()),
                kind: serde_json::from_value(v["kind"].clone())?,
                label: "Startup".into(),
                created_at_ms: v["created"].as_u64().ok_or(Error::Conflict)?,
                can_rollback: v["state"] == "applied",
                blocked_reason: (v["state"] != "applied").then(|| "Unavailable".into()),
            });
        }
        Ok(result)
    }
}

/// Link holds have a separate file lifecycle but share the read-only recovery view.
pub fn link_backups(vault: &crate::quarantine::Vault) -> Result<Vec<RegistryBackupView>> {
    use crate::quarantine::{Kind, State};
    Ok(vault
        .list()?
        .into_iter()
        .filter(|e| e.kind == Kind::StartupHold && e.state != State::Restored)
        .map(|e| RegistryBackupView {
            id: e.id,
            kind: StartupProofKind::Link,
            label: "Startup link".into(),
            created_at_ms: e.created,
            can_rollback: e.state == State::Committed,
            blocked_reason: (e.state != State::Committed).then(|| "Conflict".into()),
        })
        .collect())
}

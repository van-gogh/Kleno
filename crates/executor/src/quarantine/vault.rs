// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::{
    Request, permit::SessionPermit, quarantine::ntfs::*, registry_backup::native::crypt,
    store::native::*,
};
use kleno_domain::*;
use std::{
    fs::File,
    path::{Path, PathBuf},
};
use windows::{Win32::Storage::FileSystem::*, core::HSTRING};
mod replay;
pub struct Vault {
    root: PathBuf,
    id: Identity,
    _pins: Vec<File>,
}
pub struct Entry {
    pub id: CandidateId,
    pub batch: String,
    pub kind: Kind,
    pub created: u64,
    pub expires: u64,
    pub allocated: u64,
    pub state: State,
    pub risk: RiskLevel,
    pub rule: String,
    pub target: Value,
    ticket: Ticket,
}
impl Entry {
    pub(crate) fn isolated(&self) -> String {
        self.ticket.isolated()
    }
    pub fn original(&self) -> &str {
        &self.ticket.original
    }
    pub fn identity(&self) -> &Identity {
        &self.ticket.expected
    }
}
impl Vault {
    pub fn initialize(permit: &SessionPermit, parent: Option<&Path>) -> Result<Self> {
        if permit.check(ActionKind::QuarantineIsolate).is_err() {
            permit.check(ActionKind::StartupLinkToggle)?
        }
        let local = local()?;
        let base = parent.or(local.parent()).ok_or(Error::Denied)?;
        let pins = chain(base)?;
        if parent.is_some() {
            private(pins.last().ok_or(Error::Denied)?)?
        }
        let root = base.join("Kleno");
        let _top = mkdir(&root)?;
        let vault = root.join("Quarantine");
        let _v = mkdir(&vault)?;
        Self::open(&vault)
    }
    pub fn open(root: &Path) -> Result<Self> {
        if !root.ends_with(r"Kleno\Quarantine") {
            return Err(Error::Denied);
        }
        let pins = chain(root)?;
        let f = pins.last().ok_or(Error::Denied)?;
        private(f)?;
        Ok(Self {
            root: root.into(),
            id: snapshot(f)?.identity,
            _pins: pins,
        })
    }
    pub fn isolate(
        &self,
        req: &Request,
        proof: &FileProof,
        batch: u128,
        days: u16,
    ) -> Result<CandidateId> {
        req.permit.check(ActionKind::QuarantineIsolate)?;
        if req.check(Reversibility::Quarantine)? != text(&proof.final_path)? {
            return Err(Error::Conflict);
        }
        self.insert(req, proof, batch, days, Value::Null)
    }
    pub(crate) fn insert(
        &self,
        req: &Request,
        f: &FileProof,
        batch: u128,
        days: u16,
        target: Value,
    ) -> Result<CandidateId> {
        let item = req
            .plan
            .items()
            .iter()
            .find(|i| i.id == *req.id)
            .ok_or(Error::Denied)?;
        let hold = item.rule_version == "startup/v1/link";
        if hold == target.is_null()
            || !(1..=365).contains(&days)
            || f.volume_serial != self.id.volume
        {
            return Err(Error::Denied);
        }
        let _guard = lock(&self.root)?;
        self.reserve(f.allocated_bytes, req.permit.quota())?;
        let id = random()?;
        let t = Ticket {
            entry: u128::from_str_radix(&id, 16).map_err(|_| Error::Denied)?,
            original: text(&f.final_path)?.into(),
            parent_id: f.parent_id,
            vault: text(&self.root)?.into(),
            vault_id: self.id.id,
            expected: Identity {
                volume: f.volume_serial,
                id: f.file_id,
                bytes: f.logical_bytes,
                modified: f.modified_filetime,
            },
        };
        let mut fs = Pinned::new(&t, Action::Isolate)?;
        if fs.allocated()? != f.allocated_bytes || !(req.revalidate)(item).allowed {
            return Err(Error::Conflict);
        }
        let now = crate::startup::now()?;
        let meta = json!({"schema":1,"ticket":t.record(Action::Isolate,"intent"),"batch":format!("{batch:032x}"),"kind":if hold{"startupHold"}else{"cleanup"},"sid":sid_string()?,"created":now,"expires":now+u64::from(days)*86400000,"allocated":f.allocated_bytes,"rule":item.rule_version,"risk":item.risk,"target":target});
        let path = self.root.join(format!("{id}.meta"));
        create(&path, &crypt(&serde_json::to_vec(&meta)?, true)?)?;
        if crypt(&read(&path, 1 << 20)?, false)? != serde_json::to_vec(&meta)? {
            return Err(Error::Conflict);
        }
        apply(&mut fs, &t, Action::Isolate, None)?;
        Ok(CandidateId(id))
    }
    fn reserve(&self, additional: u64, limit: u64) -> Result<()> {
        let mut free = 0;
        let root = HSTRING::from(text(&self.root)?);
        // SAFETY: root and output remain live through this synchronous volume query.
        unsafe { GetDiskFreeSpaceExW(&root, Some(&mut free), None, None)? }
        if free < 4 << 20 {
            return Err(Error::Denied);
        }
        let mut used = 0u64;
        let index = self.list()?;
        for e in &index {
            if matches!(e.state, State::Conflict | State::Unverified) {
                return Err(Error::Conflict);
            }
            if e.state != State::Restored
                && !(e.state == State::Pending && !Path::new(&e.isolated()).try_exists()?)
            {
                used = used.checked_add(e.allocated).ok_or(Error::Denied)?
            }
        }
        for file in std::fs::read_dir(&self.root)? {
            let path = file?.path();
            let n = text(path.file_name().map(Path::new).ok_or(Error::Denied)?)?;
            if n == ".writer" || n.ends_with(".meta") {
                continue;
            }
            if !index.iter().any(|e| {
                n == format!("{}.isolated", e.id.0)
                    || n.starts_with(&format!("{}.isolated.", e.id.0)) && n.ends_with(".wal")
            }) {
                return Err(Error::Conflict);
            }
        }
        if !within_quota(used, additional, limit) {
            return Err(Error::Denied);
        }
        Ok(())
    }
    pub fn restore(
        &self,
        p: &SessionPermit,
        plan: RestorePlan,
        live: impl Fn(&Entry) -> bool,
    ) -> Result<Vec<State>> {
        p.check(ActionKind::QuarantineRestore)?;
        self.history(plan.ids(), Action::Restore, Kind::Cleanup, live)
    }
    pub fn purge(
        &self,
        p: &SessionPermit,
        plan: PurgePlan,
        live: impl Fn(&Entry) -> bool,
    ) -> Result<Vec<State>> {
        p.check(ActionKind::QuarantinePurge)?;
        self.history(plan.ids(), Action::Purge, Kind::Cleanup, live)
    }
    pub(crate) fn history(
        &self,
        ids: &[CandidateId],
        action: Action,
        kind: Kind,
        live: impl Fn(&Entry) -> bool,
    ) -> Result<Vec<State>> {
        let _guard = lock(&self.root)?;
        let index = self.list_inner(action != Action::Purge)?;
        let frozen = ids
            .iter()
            .map(|id| {
                let e = index.iter().find(|e| e.id == *id).ok_or(Error::Denied)?;
                if e.kind != kind || action == Action::Purge && !purgeable(kind, e.state) {
                    return Err(Error::Denied);
                }
                Ok(e)
            })
            .collect::<Result<Vec<_>>>()?;
        let mut results = vec![];
        for e in frozen {
            if e.state == State::Restored && action == Action::Restore {
                results.push(State::Restored);
                continue;
            }
            if e.state != State::Committed || !live(e) {
                results.push(State::Conflict);
                continue;
            }
            let t = &e.ticket;
            if let Ok(mut fs) = Pinned::new(t, action) {
                if fs.allocated()? != e.allocated || kind == Kind::Cleanup && !live(e) {
                    results.push(State::Conflict);
                    continue;
                }
                apply(
                    &mut fs,
                    t,
                    action,
                    (action == Action::Purge).then_some(&t.expected),
                )?;
                drop(fs);
                results.push(if action == Action::Purge {
                    match std::fs::symlink_metadata(t.isolated()) {
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => State::Pending,
                        _ => State::Unverified,
                    }
                } else {
                    State::Restored
                })
            } else {
                results.push(State::Conflict)
            }
        }
        Ok(results)
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{Error, Request, Result};
use kleno_domain::Reversibility;
use serde_json::{Value, json};

#[cfg(all(windows, feature = "full-write"))]
mod ntfs;
#[cfg(test)]
mod tests;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub volume: u64,
    pub id: [u8; 16],
    pub bytes: u64,
    pub modified: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Isolate,
    Restore,
    Purge,
}
pub struct Ticket {
    pub original: String,
    pub parent_id: [u8; 16],
    pub vault: String,
    pub vault_id: [u8; 16],
    pub expected: Identity,
}
impl Ticket {
    fn isolated(&self) -> String {
        format!(
            r"{}\{:032x}.isolated",
            self.vault,
            u128::from_le_bytes(self.expected.id)
        )
    }
    pub fn paths(&self, action: Action) -> (String, Option<String>) {
        match action {
            Action::Isolate => (self.original.clone(), Some(self.isolated())),
            Action::Restore => (self.isolated(), Some(self.original.clone())),
            Action::Purge => (self.isolated(), None),
        }
    }
    fn record(&self, action: Action, phase: &str) -> Value {
        let f = &self.expected;
        json!({"phase":phase,"action":format!("{action:?}"),"original":self.original,"vault":self.vault,
            "parentId":self.parent_id,"vaultId":self.vault_id,"volume":f.volume,"id":f.id,"bytes":f.bytes,"modified":f.modified})
    }
}

pub fn execute(
    req: &Request,
    ticket: &Ticket,
    action: Action,
    second_confirmation: Option<&Identity>,
) -> Result<()> {
    if req.check(Reversibility::Quarantine)? != ticket.original {
        return Err(Error::Conflict);
    }
    #[cfg(all(windows, feature = "full-write"))]
    {
        if crate::elevated_gate::account()?.1 {
            return Err(Error::Denied);
        }
        pinned(ticket, action, second_confirmation)
    }
    #[cfg(not(all(windows, feature = "full-write")))]
    {
        let _ = (action, second_confirmation);
        Err(Error::ReadOnlyHostBlocked)
    }
}

#[cfg(all(windows, feature = "full-write"))]
pub(crate) fn pinned(
    ticket: &Ticket,
    action: Action,
    confirmation: Option<&Identity>,
) -> Result<()> {
    gate_before_open(action, ticket, confirmation)?;
    let mut fs = ntfs::Pinned::new(ticket, action)?;
    apply(&mut fs, ticket, action, confirmation)
}

#[cfg(any(test, all(windows, feature = "full-write")))]
fn gate_before_open(
    action: Action,
    ticket: &Ticket,
    confirmation: Option<&Identity>,
) -> Result<()> {
    if action == Action::Purge && confirmation != Some(&ticket.expected) {
        return Err(Error::Denied);
    }
    Ok(())
}

/// Match the durable intent against the backend ticket, including both directory IDs.
pub fn recover_log(
    ticket: &Ticket,
    action: Action,
    log: &[u8],
    source: Option<&Identity>,
    destination: Option<&Identity>,
) -> Result<Recovery> {
    let mut lines = log.split_inclusive(|c| *c == b'\n');
    let intent = lines.next().ok_or(Error::Conflict)?;
    if !intent.ends_with(b"\n")
        || serde_json::from_slice::<Value>(intent)? != ticket.record(action, "intent")
    {
        return Err(Error::Conflict);
    }
    let result = reconcile(ticket, action, source, destination);
    if let Some(last) = lines.next() {
        if lines.next().is_some() {
            return Err(Error::Conflict);
        }
        if last.ends_with(b"\n")
            && (serde_json::from_slice::<Value>(last)? != ticket.record(action, "applied")
                || result == Recovery::Pending)
        {
            return Err(Error::Conflict);
        }
    }
    Ok(result)
}

#[derive(Debug, PartialEq)]
pub enum Recovery {
    Pending,
    Committed,
    Conflict,
}

/// A missing file alone never proves purge succeeded.
pub fn reconcile(
    ticket: &Ticket,
    action: Action,
    source: Option<&Identity>,
    destination: Option<&Identity>,
) -> Recovery {
    match (source, destination) {
        (Some(s), None) if s == &ticket.expected => Recovery::Pending,
        (None, Some(d)) if action != Action::Purge && d == &ticket.expected => Recovery::Committed,
        _ => Recovery::Conflict,
    }
}

#[cfg(any(test, all(windows, feature = "full-write")))]
struct Snapshot {
    identity: Identity,
    path: String,
    links: u32,
    cloud: bool,
    reparse: bool,
}
#[cfg(any(test, all(windows, feature = "full-write")))]
trait Anchored {
    fn inspect(&self) -> Result<Snapshot>;
    fn vacant(&self, path: &str) -> Result<bool>;
    fn flush_record(&mut self, record: Value) -> Result<()>;
    fn change(&mut self, dest: Option<&str>) -> Result<()>;
}

#[cfg(any(test, all(windows, feature = "full-write")))]
fn apply(
    fs: &mut impl Anchored,
    t: &Ticket,
    a: Action,
    confirmation: Option<&Identity>,
) -> Result<()> {
    gate_before_open(a, t, confirmation)?;
    let (from, to) = t.paths(a);
    let check = |fs: &dyn Anchored| -> Result<()> {
        let s = fs.inspect()?;
        if s.path != from || s.identity != t.expected || s.links != 1 || s.cloud || s.reparse {
            return Err(Error::Conflict);
        }
        if let Some(path) = &to {
            if !fs.vacant(path)? {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    };
    check(fs)?;
    fs.flush_record(t.record(a, "intent"))?;
    check(fs)?;
    fs.change(to.as_deref())?;
    fs.flush_record(t.record(a, "applied"))
}

#[cfg(any(test, all(windows, feature = "full-write")))]
fn check_ancestor(s: &Snapshot, path: &str, volume: u64, expected: Option<[u8; 16]>) -> Result<()> {
    if s.path != path
        || s.reparse
        || s.cloud
        || s.identity.volume != volume
        || expected.is_some_and(|id| id != s.identity.id)
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

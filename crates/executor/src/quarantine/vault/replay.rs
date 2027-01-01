// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
fn identity(path: &str) -> Result<Option<Identity>> {
    match open(path, false, false) {
        Ok(f) => {
            let s = snapshot(&f)?;
            if s.links != 1 {
                return Err(Error::Conflict);
            }
            private_source(&f)?;
            Ok(Some(s.identity))
        }
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
impl Vault {
    pub fn list(&self) -> Result<Vec<Entry>> {
        self.list_inner(true)
    }
    pub(super) fn list_inner(&self, inspect_original: bool) -> Result<Vec<Entry>> {
        let mut entries = vec![];
        let paths = std::fs::read_dir(&self.root)?
            .map(|d| d.map(|x| x.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        for path in paths
            .iter()
            .filter(|p| p.extension().is_some_and(|x| x == "meta"))
        {
            let m: Value = serde_json::from_slice(&crypt(&read(path, 1 << 20)?, false)?)?;
            let r = &m["ticket"];
            let string = |k: &str| m[k].as_str().map(String::from).ok_or(Error::Conflict);
            let id = r["entry"].as_str().ok_or(Error::Conflict)?;
            let t = Ticket {
                entry: u128::from_str_radix(id, 16).map_err(|_| Error::Denied)?,
                original: r["original"].as_str().ok_or(Error::Denied)?.into(),
                parent_id: serde_json::from_value(r["parentId"].clone())?,
                vault: text(&self.root)?.into(),
                vault_id: self.id.id,
                expected: Identity {
                    volume: self.id.volume,
                    id: serde_json::from_value(r["id"].clone())?,
                    bytes: r["bytes"].as_u64().ok_or(Error::Denied)?,
                    modified: r["modified"].as_u64().ok_or(Error::Denied)?,
                },
            };
            if m["schema"] != 1
                || m["sid"] != sid_string()?
                || path != &self.root.join(format!("{id}.meta"))
                || r != &t.record(Action::Isolate, "intent")
            {
                return Err(Error::Conflict);
            }
            let state = replay(&t, &paths, inspect_original).unwrap_or(State::Conflict);
            entries.push(Entry {
                id: CandidateId(id.into()),
                batch: string("batch")?,
                kind: match string("kind")?.as_str() {
                    "startupHold" => Kind::StartupHold,
                    "cleanup" => Kind::Cleanup,
                    _ => return Err(Error::Denied),
                },
                created: m["created"].as_u64().ok_or(Error::Denied)?,
                expires: m["expires"].as_u64().ok_or(Error::Denied)?,
                allocated: m["allocated"].as_u64().ok_or(Error::Denied)?,
                state,
                risk: serde_json::from_value(m["risk"].clone())?,
                rule: string("rule")?,
                target: m["target"].clone(),
                ticket: t,
            })
        }
        Ok(entries)
    }
}
fn replay(t: &Ticket, paths: &[PathBuf], original: bool) -> Result<State> {
    let prefix = format!("{}.", t.isolated());
    let mut ops = vec![];
    for path in paths {
        let Some(name) = text(path)?.strip_prefix(&prefix) else {
            continue;
        };
        let parts = name.split('.').collect::<Vec<_>>();
        let [action, seq, "wal"] = parts.as_slice() else {
            return Err(Error::Conflict);
        };
        let action = match *action {
            "Purge" => Action::Purge,
            "Restore" => Action::Restore,
            "Isolate" => Action::Isolate,
            _ => return Err(Error::Conflict),
        };
        let data = read(path, 1 << 20)?;
        if data.is_empty() {
            return Err(Error::Conflict);
        }
        let mut count = 0;
        for line in data.split_inclusive(|&b| b == b'\n') {
            if count > 1 || !line.ends_with(b"\n") {
                return Err(Error::Conflict);
            }
            let value: Value =
                serde_json::from_slice(&crypt(&serde_json::from_slice::<Vec<u8>>(line)?, false)?)?;
            if value != t.record(action, if count == 0 { "intent" } else { "applied" }) {
                return Err(Error::Conflict);
            }
            count += 1;
        }
        ops.push((
            seq.parse::<u128>().map_err(|_| Error::Conflict)?,
            action,
            count == 2,
        ))
    }
    ops.sort_by_key(|o| o.0);
    if ops.first().is_none_or(|o| o.1 != Action::Isolate)
        || ops.windows(2).any(|w| {
            w[0].0 == w[1].0
                || w[1].1 == Action::Isolate
                || w[0].1 == Action::Purge
                || w[0].1 == Action::Restore && w[0].2
        })
    {
        return Err(Error::Conflict);
    }
    let (_, a, applied) = *ops.last().ok_or(Error::Conflict)?;
    let isolated = identity(&t.isolated())?;
    if a == Action::Purge {
        return Ok(if applied && isolated.is_none() {
            State::Pending
        } else {
            State::Unverified
        });
    }
    if a == Action::Restore && applied && isolated.is_none() {
        return Ok(State::Restored);
    }
    if isolated.as_ref() == Some(&t.expected) {
        if a == Action::Isolate && applied {
            return Ok(State::Committed);
        }
        if original && identity(&t.original)?.is_none() {
            return Ok(State::Committed);
        }
    }
    if original
        && !applied
        && isolated.is_none()
        && identity(&t.original)?.as_ref() == Some(&t.expected)
    {
        return Ok(if a == Action::Restore {
            State::Restored
        } else {
            State::Pending
        });
    }
    Ok(State::Conflict)
}

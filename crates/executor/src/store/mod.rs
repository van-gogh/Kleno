// SPDX-License-Identifier: GPL-3.0-or-later
pub use kleno_domain::SettingsCorruptionState as CorruptionState;
use kleno_domain::*;
use serde_json::{Value, json};
use std::collections::HashSet;
#[cfg(all(windows, feature = "full-write"))]
mod disk;
#[cfg(all(windows, feature = "full-write"))]
pub(crate) mod native;
#[cfg(all(windows, feature = "full-write"))]
pub use disk::*;
pub mod audit;

fn path_ok(p: &str) -> bool {
    p.get(1..3) == Some(":\\")
        && p.as_bytes()[0].is_ascii_alphabetic()
        && p[3..].split('\\').all(|c| {
            !c.is_empty()
                && !c.ends_with([' ', '.'])
                && !c.contains(['/', ':', '%', '?', '*', '\0', '~'])
        })
}
pub fn decode(data: &[u8]) -> Result<SettingsV1, CorruptionState> {
    use CorruptionState::*;
    if data.len() > 1 << 20 {
        return Err(Corrupt);
    }
    let doc: Value = serde_json::from_slice(data).map_err(|_| Corrupt)?;
    if doc["schemaVersion"].as_u64().is_some_and(|v| v > 1) {
        return Err(UnsupportedVersion);
    }
    let s: SettingsV1 = serde_json::from_slice(data).map_err(|_| Corrupt)?;
    let q = &s.quarantine;
    let mut ids = HashSet::new();
    let mut vols = HashSet::new();
    if s.schema_version != 1
        || s.revision == 0
        || !(1..=365).contains(&s.scan.temp_age_days)
        || !(256..=1048576).contains(&q.limit_mib)
        || !(50..=95).contains(&q.remind_at_percent)
        || !(1..=365).contains(&q.retention_days)
        || !(2..=20).contains(&s.audit.max_files)
        || !(1..=16).contains(&s.audit.file_mib)
        || s.protection.paths.len() > 256
        || s.protection.apps.len() > 256
        || s.backup.root.0.is_empty()
        || q.volume_overrides.iter().any(|r| {
            r.volume_guid.is_empty()
                || !vols.insert(r.volume_guid.to_lowercase())
                || r.store_id.0.is_empty()
        })
        || s.protection.paths.iter().any(|r| {
            !ids.insert(&r.id)
                || r.id.0.is_empty()
                || !path_ok(&r.canonical_path)
                || r.volume_guid.is_empty()
                || r.file_id.len() != 32
                || u128::from_str_radix(&r.file_id, 16).unwrap_or(0) == 0
        })
        || s.protection.apps.iter().any(|a| {
            !ids.insert(&a.id)
                || a.id.0.is_empty()
                || a.identity.trim().is_empty()
                || a.scope.is_empty()
                || a.verified_roots.iter().any(|r| !path_ok(r))
        })
    {
        return Err(Corrupt);
    }
    Ok(s)
}

pub fn empty_stores() -> Value {
    json!({"schemaVersion":1,"revision":1,"roots":[]})
}
pub fn validate_stores(doc: &Value) -> Result<(), CorruptionState> {
    use CorruptionState::*;
    if doc["schemaVersion"].as_u64().is_some_and(|n| n > 1) {
        return Err(UnsupportedVersion);
    }
    let mut ids = HashSet::new();
    if doc["schemaVersion"] != 1
        || doc.as_object().ok_or(Corrupt)?.len() != 3
        || doc["revision"]
            .as_u64()
            .is_none_or(|n| n == 0 || n > u32::MAX as u64)
    {
        return Err(Corrupt);
    }
    for r in doc["roots"].as_array().ok_or(Corrupt)? {
        if !ids.insert(r["id"].as_str().ok_or(Corrupt)?)
            || r["id"] == ""
            || !matches!(r["kind"].as_str(), Some("vault" | "backup"))
            || !r["retired"].is_boolean()
            || !path_ok(r["path"].as_str().ok_or(Corrupt)?)
            || ["sid", "volume", "fileId"]
                .iter()
                .any(|k| r[k].as_str().is_none_or(str::is_empty))
        {
            return Err(Corrupt);
        }
    }
    Ok(())
}

#[test]
fn settings_fail_closed() {
    let s = SettingsV1::default();
    let mut v = json!(s);
    assert_eq!(decode(&serde_json::to_vec(&v).unwrap()).unwrap(), s);
    for bad in [b"{".as_slice(), br#"{"schemaVersion":2}"#, b"{}"] {
        assert!(decode(bad).is_err())
    }
    v["scan"]["tempAgeDays"] = json!(366);
    assert!(decode(&serde_json::to_vec(&v).unwrap()).is_err());
    assert!(validate_stores(&empty_stores()).is_ok());
    assert!(validate_stores(&json!({"schemaVersion":2})).is_err());
}

#[cfg(any(test, all(windows, feature = "full-write")))]
fn transaction(
    data: &[u8],
    stage: impl FnOnce() -> crate::Result<()>,
    publish: impl FnOnce() -> crate::Result<()>,
    read: impl Fn(bool) -> crate::Result<Vec<u8>>,
) -> crate::Result<()> {
    stage()?;
    if read(false)? != data {
        return Err(crate::Error::Conflict);
    }
    publish()?;
    if read(true)? != data {
        return Err(crate::Error::Conflict);
    }
    Ok(())
}
#[test]
fn atomic_settings_only_publish_verified_stage() {
    use std::cell::RefCell;
    let current = RefCell::new(b"old".to_vec());
    for fail in [true, false] {
        let result = transaction(
            b"new",
            || Ok(()),
            || {
                current.replace(b"new".to_vec());
                Ok(())
            },
            |published| {
                Ok(if published {
                    current.borrow().clone()
                } else if fail {
                    b"truncated".to_vec()
                } else {
                    b"new".to_vec()
                })
            },
        );
        assert_eq!(result.is_err(), fail);
        assert_eq!(
            *current.borrow(),
            if fail { b"old" } else { b"new" }.to_vec()
        );
    }
}

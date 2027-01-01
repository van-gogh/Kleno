// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use ex::{
    quarantine::{Identity, Kind, State, Vault},
    startup::{Backups, link},
};
#[derive(Clone)]
pub(super) struct Stored {
    pub root: PathBuf,
    pub view: QuarantineEntryView,
    pub identity: Identity,
}
#[derive(Clone)]
pub(super) struct Backup {
    pub root: PathBuf,
    pub view: RegistryBackupView,
    pub target: Option<FileProof>,
    pub key: String,
}
pub(super) fn roots(c: &Config, kind: &str) -> Res<Vec<PathBuf>> {
    if c.health != SettingsCorruptionState::Healthy {
        return Err(NeedsReview);
    }
    let local = known_folders::local_app_data()
        .map_err(|_| NeedsReview)?
        .join("Kleno");
    if !local.try_exists().map_err(|_| NeedsReview)? {
        return Ok(vec![]);
    }
    let (settings, doc) = Profile::open()
        .map_err(|_| NeedsReview)?
        .load()
        .map_err(|_| NeedsReview)?;
    if settings != c.settings || doc != c.roots {
        return Err(Stale);
    }
    let mut result = vec![];
    let default = local.join(if kind == "vault" {
        "Quarantine"
    } else {
        "RegistryBackups"
    });
    if default.try_exists().map_err(|_| NeedsReview)? {
        result.push(default)
    }
    for row in doc["roots"].as_array().ok_or(NeedsReview)? {
        if row["kind"] == kind {
            let path = PathBuf::from(row["path"].as_str().ok_or(NeedsReview)?);
            if !result.contains(&path) {
                result.push(path)
            }
        }
    }
    Ok(result)
}
pub(super) fn active(c: &Config, id: &CandidateId) -> Res<PathBuf> {
    c.roots["roots"]
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|v| v["id"] == id.0 && v["retired"] == false)
        })
        .and_then(|v| v["path"].as_str())
        .map(PathBuf::from)
        .ok_or(NeedsReview)
}
pub(super) fn summary(s: &mut Session, mut v: QuarantineSummaryView) -> Res<QuarantineSummaryView> {
    s.write.entries.clear();
    let c = &s.config;
    let writable = c.policy.mode == WriteMode::FullWriteUser;
    let mut groups = HashMap::new();
    let mut expired = false;
    for root in roots(c, "vault")? {
        for e in Vault::open(&root)
            .and_then(|v| v.list())
            .map_err(|_| NeedsReview)?
        {
            if e.state == State::Restored {
                continue;
            }
            if e.state != State::Pending {
                v.used_bytes = v.used_bytes.checked_add(e.allocated).ok_or(Quota)?
            }
            if e.kind != Kind::Cleanup {
                continue;
            }
            let state = match e.state {
                State::Committed => QuarantineState::Isolated,
                State::Pending => QuarantineState::Pending,
                State::Conflict => QuarantineState::Conflict,
                _ => QuarantineState::NeedsReview,
            };
            let allowed = writable && state == QuarantineState::Isolated && allowed_path(c, &e);
            let free = std::path::Path::new(e.original())
                .try_exists()
                .is_ok_and(|exists| !exists);
            let view = QuarantineEntryView {
                id: e.id.clone(),
                batch_id: CandidateId(e.batch.clone()),
                original_path: e.original().into(),
                volume_label: e.original().chars().take(2).collect(),
                allocated_bytes: e.allocated,
                risk: e.risk,
                created_at_ms: e.created,
                expires_at_ms: e.expires,
                state,
                can_restore: allowed && free,
                can_purge: allowed,
                blocked_reason: if !allowed {
                    Some("仅查看或状态待核验".into())
                } else if !free {
                    Some("原位置已占用，不能覆盖".into())
                } else {
                    None
                },
            };
            expired |= view.can_purge && view.expires_at_ms <= now();
            let batch = groups
                .entry(e.batch.clone())
                .or_insert_with(|| QuarantineBatchView {
                    id: view.batch_id.clone(),
                    created_at_ms: e.created,
                    entries: vec![],
                    can_restore: false,
                    can_purge: false,
                });
            batch.can_restore |= view.can_restore;
            batch.can_purge |= view.can_purge;
            batch.entries.push(view.clone());
            s.write.entries.push(Stored {
                root: root.clone(),
                view,
                identity: e.identity().clone(),
            });
        }
    }
    v.batches = groups.into_values().collect();
    v.batches
        .sort_by_key(|b| std::cmp::Reverse(b.created_at_ms));
    if v.batches.iter().any(|b| b.can_purge) {
        v.all_id = Some(CandidateId("vault:all".into()))
    }
    if expired {
        v.expired_id = Some(CandidateId("vault:expired".into()))
    }
    if c.settings.quarantine.reminders {
        if expired {
            v.warnings.push("有到期项目，不会自动清除".into())
        }
        if v.used_bytes.saturating_mul(100)
            >= v.limit_bytes * u64::from(c.settings.quarantine.remind_at_percent)
        {
            v.warnings.push("隔离仓已达到容量提醒线".into())
        }
    }
    Ok(v)
}
pub(super) fn allowed_path(c: &Config, e: &ex::quarantine::Entry) -> bool {
    catalog::with_fs(|fs| {
        let guard = clean::protection::Protection::new(fs, &c.policy);
        let path = e.original();
        !kleno_plan::protection::hard(&path.to_lowercase())
            && guard.reason(path).is_none()
            && !c
                .policy
                .protection
                .paths
                .iter()
                .any(|r| r.file_id == clean::protection::file_id(&e.identity().id))
            && std::path::Path::new(path)
                .parent()
                .and_then(|p| p.to_str())
                .is_some_and(|p| guard.check(p, true).is_ok())
    })
}
pub(super) fn backups(c: &Config) -> Res<Vec<Backup>> {
    let mut list = vec![];
    for root in roots(c, "backup")? {
        let b = Backups::open(&root).map_err(|_| NeedsReview)?;
        for view in b.list().map_err(|_| NeedsReview)? {
            let f = b.path(&view.id).ok().and_then(|p| catalog::proof(&p).ok());
            let key = f.as_ref().and_then(|f| b.verified_key(&view.id, f).ok());
            list.push(backup(c, root.clone(), view, f, key))
        }
    }
    for root in roots(c, "vault")? {
        for e in Vault::open(&root)
            .and_then(|v| v.list())
            .map_err(|_| NeedsReview)?
        {
            if e.kind != Kind::StartupHold || e.state == State::Restored {
                continue;
            }
            let f = e.target["path"]
                .as_str()
                .and_then(|p| catalog::proof(p).ok());
            let key = f
                .as_ref()
                .filter(|f| link::held(&e, f) && allowed_path(c, &e))
                .map(|_| e.original().into());
            let view = RegistryBackupView {
                id: e.id.clone(),
                kind: StartupProofKind::Link,
                label: e.original().into(),
                created_at_ms: e.created,
                can_rollback: true,
                blocked_reason: None,
            };
            list.push(backup(c, root.clone(), view, f, key))
        }
    }
    list.sort_by_key(|b| std::cmp::Reverse(b.view.created_at_ms));
    Ok(list)
}
fn backup(
    c: &Config,
    root: PathBuf,
    mut view: RegistryBackupView,
    target: Option<FileProof>,
    key: Option<String>,
) -> Backup {
    view.can_rollback &= c.policy.mode == WriteMode::FullWriteUser
        && key.is_some()
        && target
            .as_ref()
            .is_some_and(|f| catalog::valid(&c.policy, f));
    view.blocked_reason = (!view.can_rollback).then(|| "仅查看、已恢复或启动配置发生变化".into());
    if let Some(k) = &key {
        view.label = k.clone()
    }
    Backup {
        root,
        view,
        target,
        key: key.unwrap_or_default(),
    }
}
pub(super) fn disabled(c: &Config) -> Res<Vec<startup::Disabled>> {
    Ok(backups(c)?
        .into_iter()
        .filter(|b| !b.key.is_empty())
        .filter_map(|b| {
            Some(startup::Disabled {
                backup: b.view,
                key: b.key,
                target: b.target?,
            })
        })
        .collect())
}

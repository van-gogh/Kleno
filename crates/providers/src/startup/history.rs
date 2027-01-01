// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;

/// Supplied only from the same-SID verified backup ledger. can_rollback must include
/// the expected-after check (absence for Run/link, exact disabled definition for tasks).
pub struct Disabled {
    pub backup: RegistryBackupView,
    pub key: String,
    pub target: FileProof,
}

pub(super) fn join(
    out: &mut StartupScanSnapshot,
    guard: &Protection<'_>,
    history: &[Disabled],
    roots: &HashMap<String, String>,
    sources: &[(StartupSource, String, String)],
) {
    for record in history {
        let b = &record.backup;
        let source = match b.kind {
            StartupProofKind::Run => StartupSource::HkcuRun,
            StartupProofKind::Link => StartupSource::StartupFolder,
            StartupProofKind::Task => StartupSource::ScheduledTask,
        };
        let path = record.target.final_path.to_str().unwrap_or_default();
        let name = record.key.rsplit('\\').next().unwrap_or_default();
        let link = source == StartupSource::StartupFolder;
        let valid_location = !link
            || (name.to_lowercase().ends_with(".lnk")
                && record.key.rsplit_once('\\').is_some_and(|(p, _)| {
                    roots
                        .get("Startup")
                        .is_some_and(|root| root.trim_end_matches('\\').eq_ignore_ascii_case(p))
                })
                && guard.reason(&record.key).is_none());
        let task = source == StartupSource::ScheduledTask;
        let index = out.items.len();
        let found = sources
            .iter()
            .position(|(kind, key, _)| *kind == source && key.eq_ignore_ascii_case(&record.key));
        let current = found.and_then(|i| out.items.get_mut(i));
        let conflict = if task {
            current.as_ref().is_none_or(|i| {
                i.control_state != StartupControlState::TaskDisabled || i.requires_admin
            }) || found.is_none_or(|i| !sources[i].2.eq_ignore_ascii_case(path))
        } else {
            current.is_some()
        };
        let allowed = valid_location
            && b.can_rollback
            && !b.id.0.is_empty()
            && b.blocked_reason.is_none()
            && !record.key.is_empty()
            && !conflict
            && permitted(source, guard.policy)
            && !guard.wsl.associated(&record.key)
            && check::reason(if link { name } else { &record.key }, path, "").is_none()
            && check::target(path, StartupSource::StartupFolder, roots).is_ok()
            && guard
                .check(path, false)
                .is_ok_and(|p| p == record.target && p.link_count == 1);
        let item = StartupItem {
            id: CandidateId(format!("startup:{}:{}", out.generation.0, index)),
            source,
            name: b.label.clone(),
            enabled: false,
            control_state: StartupControlState::DisabledByKleno,
            backup_id: Some(b.id.0.clone()),
            can_toggle: allowed,
            publisher: None,
            display_command: path.into(),
            requires_admin: false,
            protected_reason: if allowed {
                None
            } else {
                Some(
                    b.blocked_reason
                        .clone()
                        .unwrap_or_else(|| "备份冲突、目标变化或当前仅供查看".into()),
                )
            },
        };
        if task
            && !conflict
            && let Some(slot) = current
        {
            *slot = StartupItem {
                id: slot.id.clone(),
                ..item
            };
        } else {
            out.items.push(item)
        }
    }
}

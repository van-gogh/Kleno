// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
pub(super) fn license() -> &'static str {
    include_str!("../../../../LICENSE")
}
pub(super) fn notices() -> &'static str {
    include_str!("../../../../THIRD_PARTY_NOTICES.md")
}
pub(super) fn audit(_h: &Host, _q: AuditQuery) -> Res<Value> {
    #[cfg(feature = "full-write")]
    if known_folders::local_app_data()
        .and_then(|p| p.join("Kleno").try_exists())
        .map_err(|_| NeedsReview)?
    {
        return output(
            Profile::open()
                .and_then(|p| p.audit(&_q))
                .map_err(|_| NeedsReview)?,
        );
    }
    output(AuditPage {
        entries: vec![],
        next_cursor: None,
    })
}
pub(super) fn vault(h: &Host) -> Res<Value> {
    let mut s = h.lock()?;
    let generation = s.begin("vault")?;
    let view = QuarantineSummaryView {
        generation,
        batches: vec![],
        all_id: None,
        expired_id: None,
        used_bytes: 0,
        limit_bytes: s.config.policy.quota_bytes,
        warnings: vec![],
    };
    #[cfg(feature = "full-write")]
    let view = inventory::summary(&mut s, view)?;
    output(view)
}
pub(super) fn backups(h: &Host) -> Res<Value> {
    let mut s = h.lock()?;
    let generation = s.begin("backup")?;
    #[cfg(feature = "full-write")]
    let backups = {
        s.write.backups = inventory::backups(&s.config)?;
        s.write.backups.iter().map(|b| b.view.clone()).collect()
    };
    #[cfg(feature = "readonly-host")]
    let backups = vec![];
    output(BackupListView {
        generation,
        backups,
    })
}

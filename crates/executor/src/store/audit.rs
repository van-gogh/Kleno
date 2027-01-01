// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{Error, Result};
use kleno_domain::*;
pub fn redact(mut row: AuditEntryView) -> AuditEntryView {
    row.reason_code = None;
    row.batch_id = row
        .batch_id
        .filter(|id| id.0.len() == 32 && id.0.bytes().all(|c| c.is_ascii_hexdigit()));
    row
}
pub fn page(rows: impl IntoIterator<Item = AuditEntryView>, q: &AuditQuery) -> Result<AuditPage> {
    let limit = q.limit.unwrap_or(50) as usize;
    let offset = q
        .cursor
        .as_deref()
        .unwrap_or("0")
        .parse::<usize>()
        .map_err(|_| Error::Denied)?;
    if !(1..=200).contains(&limit) {
        return Err(Error::Denied);
    }
    let mut entries = rows
        .into_iter()
        .filter(|r| {
            q.action.is_none_or(|a| a == r.action)
                && q.outcome.is_none_or(|o| o == r.outcome)
                && q.from_ms.is_none_or(|t| t <= r.timestamp_ms)
                && q.to_ms.is_none_or(|t| t >= r.timestamp_ms)
        })
        .skip(offset)
        .take(limit + 1)
        .map(redact)
        .collect::<Vec<_>>();
    let next_cursor = (entries.len() > limit).then(|| (offset + limit).to_string());
    entries.truncate(limit);
    Ok(AuditPage {
        entries,
        next_cursor,
    })
}
#[cfg(all(windows, feature = "full-write"))]
use {super::native::*, std::path::Path};
#[cfg(all(windows, feature = "full-write"))]
pub(super) fn append(root: &Path, row: AuditEntryView, settings: AuditSettings) -> Result<()> {
    let dir = root.join("audit");
    let _pin = mkdir(&dir)?;
    let path = |n: u8| dir.join(format!("{n}.jsonl"));
    let mut data = if path(0).try_exists()? {
        read(&path(0), 16 << 20)?
    } else {
        vec![]
    };
    let line = serde_json::to_vec(&redact(row))?;
    if data.len() + line.len() + 1 > (settings.file_mib as usize) << 20 {
        for n in (1..settings.max_files).rev() {
            if path(n - 1).try_exists()? {
                atomic(&path(n), &read(&path(n - 1), 16 << 20)?)?
            }
        }
        data.clear();
    }
    data.extend(line);
    data.push(b'\n');
    atomic(&path(0), &data)
}
#[cfg(all(windows, feature = "full-write"))]
pub(super) fn query(root: &Path, q: &AuditQuery) -> Result<AuditPage> {
    let dir = root.join("audit");
    if !dir.try_exists()? {
        return page([], q);
    }
    let pins = chain(&dir)?;
    crate::quarantine::ntfs::private(pins.last().ok_or(Error::Denied)?)?;
    let mut rows = vec![];
    for n in 0..20 {
        let p = dir.join(format!("{n}.jsonl"));
        if p.try_exists()? {
            let bytes = read(&p, 16 << 20)?;
            for line in bytes.rsplit(|&b| b == b'\n').filter(|l| !l.is_empty()) {
                rows.push(serde_json::from_slice(line)?)
            }
        }
    }
    page(rows, q)
}
#[test]
fn private_fields_never_logged() {
    let row = AuditEntryView {
        timestamp_ms: 1,
        batch_id: Some(CandidateId("S-1-secret".into())),
        reason_code: Some("C:\\token".into()),
        action: ActionKind::SettingsSave,
        outcome: ExecutionOutcomeKind::Succeeded,
        mode: WriteMode::FullWriteUser,
        count: 1,
        bytes: 0,
    };
    let result = page(
        vec![row; 2],
        &AuditQuery {
            limit: Some(1),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(result.next_cursor.as_deref(), Some("1"));
    assert!(result.entries[0].batch_id.is_none() && result.entries[0].reason_code.is_none());
}

// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use serde_json::{from_value, json, to_value};

fn candidate() -> CandidateItem {
    CandidateItem::new(CandidateId("c1".into()), ModuleKind::Clean, "Cache".into())
}

#[test]
fn selection_is_never_imported() {
    let item = candidate();
    assert!(!item.selected);
    let mut wire = to_value(item).unwrap();
    wire["selected"] = json!(true);
    assert!(!from_value::<CandidateItem>(wire).unwrap().selected);
}

#[test]
fn confirmation_requires_current_version_and_eligible_selection() {
    let mut draft = DraftPlan {
        generation: ScanGeneration(1),
        version: PlanVersion(2),
        items: vec![candidate()],
    };
    assert!(draft.clone().confirm(PlanVersion(2)).is_err());
    draft.items[0].selected = true;
    assert!(draft.clone().confirm(PlanVersion(2)).is_err());
    draft.items[0].risk = RiskLevel::Low;
    draft.items[0].reversibility = Reversibility::Quarantine;
    assert!(draft.clone().confirm(PlanVersion(1)).is_err());
    assert_eq!(draft.confirm(PlanVersion(2)).unwrap().items().len(), 1);
}

#[test]
fn only_unique_local_files_count_as_reclaimable() {
    for (links, cloud, reparse, expected) in [
        (1, false, false, 4096),
        (2, false, false, 0),
        (1, true, false, 0),
        (1, false, true, 0),
    ] {
        assert_eq!(
            SizeMetrics::new(6, 4096, links, cloud, reparse).reclaimable_bytes,
            expected
        );
    }
}

#[test]
fn ipc_uses_camel_case_and_scalar_ids() {
    let wire = to_value(candidate()).unwrap();
    assert_eq!(wire["id"], "c1");
    assert_eq!(wire["requiresAdmin"], false);
    assert_eq!(wire["size"]["isReparsePoint"], false);
    assert_eq!(wire["reversibility"], "readOnly");
    assert_eq!(
        to_value(AppInstallSource::Win32Registry).unwrap(),
        "win32Registry"
    );
}

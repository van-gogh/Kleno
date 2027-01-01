// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use serde_json::{from_value, json, to_value};

#[test]
fn restore_rejects_empty_or_duplicate_items_before_verification() {
    let id = CandidateId("a".into());
    let issue = |items| RestorePlan::issue(ScanGeneration(1), PlanVersion(2), items, |_| panic!());
    assert_eq!(issue(vec![]).unwrap_err(), "empty history plan");
    assert_eq!(
        issue(vec![id.clone(), id]).unwrap_err(),
        "duplicate history plan item"
    );
}

#[test]
fn purge_rejects_failed_verification() {
    let items = vec![CandidateId("a".into())];
    let result = PurgePlan::issue(ScanGeneration(1), PlanVersion(2), items, |_| false);
    assert_eq!(result.unwrap_err(), "history plan verification failed");
}

#[test]
fn rollback_preserves_verified_items_and_versions() {
    let items = vec![CandidateId("b".into()), CandidateId("a".into())];
    let plan = RollbackPlan::issue(ScanGeneration(1), PlanVersion(2), items.clone(), |ids| {
        ids == items.as_slice()
    })
    .unwrap();
    assert_eq!(plan.generation(), ScanGeneration(1));
    assert_eq!(plan.version(), PlanVersion(2));
    assert_eq!(plan.ids(), items.as_slice());
}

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
fn high_risk_requires_a_matching_second_confirmation_and_a_separate_plan() {
    let mut high = candidate();
    high.risk = RiskLevel::High;
    high.reversibility = Reversibility::Quarantine;
    high.selected = true;
    let generation = ScanGeneration(1);
    let version = PlanVersion(2);
    let draft = DraftPlan {
        generation,
        version,
        items: vec![high.clone()],
    };
    let confirm = |generation, version| Confirmation::HighRisk {
        generation,
        version,
        id: &high.id,
    };
    let second = confirm(generation, version);
    assert!(!high.can_plan());
    assert!(draft.clone().confirm(version).is_err());
    assert!(
        draft
            .clone()
            .confirm(confirm(ScanGeneration(0), version))
            .is_err()
    );
    assert!(
        draft
            .clone()
            .confirm(confirm(generation, PlanVersion(1)))
            .is_err()
    );
    let mut mixed = draft.clone();
    let mut low = high.clone();
    low.risk = RiskLevel::Low;
    low.id = CandidateId("other".into());
    mixed.items.push(low);
    assert!(mixed.clone().confirm(version).is_err());
    assert!(mixed.confirm(second).is_err());
    let mut wrong = draft.clone();
    wrong.items[0].id = CandidateId("other".into());
    assert!(wrong.confirm(second).is_err());
    let mut unselected = draft.clone();
    unselected.items[0].selected = false;
    assert!(unselected.confirm(second).is_err());
    let plan = draft.confirm(second).unwrap();
    assert!(plan.allows_item(&high));
    let mut changed = high.clone();
    changed.id = CandidateId("other".into());
    assert!(!plan.allows_item(&changed));
    changed = high.clone();
    changed.display_path = "different".into();
    assert!(!plan.allows_item(&changed));
    changed.risk = RiskLevel::Low;
    assert!(!plan.allows_item(&changed));
}

#[test]
fn regular_authority_is_limited_to_frozen_members() {
    let mut item = candidate();
    item.selected = true;
    item.reversibility = Reversibility::Quarantine;
    for risk in [RiskLevel::Low, RiskLevel::Medium] {
        item.risk = risk;
        let draft = DraftPlan {
            generation: ScanGeneration(1),
            version: PlanVersion(2),
            items: vec![item.clone()],
        };
        let plan = draft.confirm(PlanVersion(2)).unwrap();
        assert!(plan.allows_item(&item));
        let mut other = item.clone();
        other.id = CandidateId("other".into());
        assert!(!plan.allows_item(&other));
        item.risk = RiskLevel::High;
        assert!(!plan.allows_item(&item));
    }
}

#[test]
fn settings_defaults_are_explicit_and_patches_reject_paths() {
    let mut value = to_value(SettingsV1::default()).unwrap();
    assert_eq!(value["quarantine"]["limitMib"], 2048);
    assert_eq!(value["scan"]["tempAgeDays"], 7);
    value.as_object_mut().unwrap().remove("protection");
    assert!(from_value::<SettingsV1>(value).is_err());
    assert!(from_value::<SettingsPatch>(json!({"path": "x"})).is_err());
    assert!(
        from_value::<SettingsPatch>(json!({"addApps":[{"id":"i","generation":1,"path":"x"}]}))
            .is_err()
    );
    assert!(from_value::<RevealTarget>(json!({"source":"clean","generation":1,"id":"i"})).is_err());
    assert_eq!(
        to_value(ExecutionOutcome::Unverified).unwrap(),
        "unverified"
    );
    let info =
        from_value::<AppInfo>(json!({"name":"Kleno","version":"0","readOnly":true})).unwrap();
    assert!(info.allowed_actions.is_empty());
    assert_eq!(info.mode, WriteMode::ReadOnlyBuild);
}

#[test]
fn neither_confirmation_can_override_protection_or_read_only() {
    for risk in [
        RiskLevel::Low,
        RiskLevel::Medium,
        RiskLevel::High,
        RiskLevel::Protected,
    ] {
        for mode in [Reversibility::ReadOnly, Reversibility::Quarantine] {
            for reason in [None, Some("blocked".to_owned())] {
                let mut item = candidate();
                item.selected = true;
                item.risk = risk;
                item.reversibility = mode;
                item.protected_reason = reason;
                let generation = ScanGeneration(1);
                let version = PlanVersion(1);
                let draft = DraftPlan {
                    generation,
                    version,
                    items: vec![item.clone()],
                };
                let eligible = risk != RiskLevel::Protected
                    && mode != Reversibility::ReadOnly
                    && item.protected_reason.is_none();
                assert_eq!(item.can_plan(), eligible && risk != RiskLevel::High);
                assert_eq!(draft.clone().confirm(version).is_ok(), item.can_plan());
                let second = Confirmation::HighRisk {
                    generation,
                    version,
                    id: &item.id,
                };
                assert_eq!(
                    draft.confirm(second).is_ok(),
                    eligible && risk == RiskLevel::High
                );
            }
        }
    }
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

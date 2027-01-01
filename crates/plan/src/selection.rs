// SPDX-License-Identifier: GPL-3.0-or-later
use crate::protection::{canonical, evaluate_for};
use kleno_domain::*;
use std::collections::{HashMap, HashSet};

/// Backend-only identity map from the scan, including aliases across modules.
#[derive(Default)]
pub struct Selection {
    generation: ScanGeneration,
    admin: bool,
    version: PlanVersion,
    ids: Vec<CandidateId>,
    identities: HashMap<CandidateId, (u64, [u8; 16])>,
}
impl Selection {
    pub fn refresh(&mut self, generation: ScanGeneration, admin: bool) {
        if (self.generation, self.admin) != (generation, admin) {
            self.ids.clear();
            self.identities.clear();
            self.generation = generation;
            self.admin = admin;
            self.bump();
        }
    }
    fn bump(&mut self) {
        self.version.0 = self
            .version
            .0
            .checked_add(1)
            .expect("plan version exhausted");
    }
    pub fn version(&self) -> PlanVersion {
        self.version
    }
    pub fn select(&mut self, id: CandidateId, identity: Option<(u64, [u8; 16])>) {
        if !self.ids.contains(&id) {
            if let Some(key) = identity {
                self.identities.insert(id.clone(), key);
            }
            self.ids.push(id);
            self.bump();
        }
    }
    pub fn deselect(&mut self, id: &CandidateId) {
        if let Some(pos) = self.ids.iter().position(|i| i == id) {
            self.ids.remove(pos);
            self.identities.remove(id);
            self.bump();
        }
    }
    pub fn confirm<'a>(
        &mut self,
        generation: ScanGeneration,
        admin: bool,
        expected: impl Into<Confirmation<'a>>,
        catalog: &[CandidateItem],
    ) -> Result<ConfirmedPlan, &'static str> {
        self.refresh(generation, admin);
        let expected = expected.into();
        let mut plan = build(generation, self.version, catalog, &self.ids, expected)?;
        if !admin && plan.items.iter().any(|i| i.requires_admin) {
            return Err("administrator required");
        }
        let mut objects = HashSet::new();
        plan.items.retain(|i| {
            self.identities
                .get(&i.id)
                .is_none_or(|key| objects.insert(*key))
        });
        let confirmed = plan.confirm(expected)?;
        self.ids.clear();
        self.identities.clear();
        self.bump();
        Ok(confirmed)
    }
}

pub fn draft(
    generation: ScanGeneration,
    version: PlanVersion,
    catalog: &[CandidateItem],
    selected: &[CandidateId],
) -> Result<DraftPlan, &'static str> {
    build(
        generation,
        version,
        catalog,
        selected,
        Confirmation::Regular(version),
    )
}

pub fn preview_high(
    generation: ScanGeneration,
    version: PlanVersion,
    catalog: &[CandidateItem],
    id: &CandidateId,
) -> Result<DraftPlan, &'static str> {
    build(
        generation,
        version,
        catalog,
        std::slice::from_ref(id),
        Confirmation::HighRisk {
            generation,
            version,
            id,
        },
    )
}

fn build(
    generation: ScanGeneration,
    version: PlanVersion,
    catalog: &[CandidateItem],
    selected: &[CandidateId],
    confirmation: Confirmation<'_>,
) -> Result<DraftPlan, &'static str> {
    if selected.is_empty() || selected.iter().collect::<HashSet<_>>().len() != selected.len() {
        return Err("empty or duplicate selection");
    }
    let mut index = HashMap::new();
    for item in catalog {
        if index.insert(&item.id, item).is_some() {
            return Err("ambiguous candidate");
        }
    }
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    let mut uninstall = false;
    for id in selected {
        let mut item = (*index.get(id).ok_or("unknown candidate")?).clone();
        if !evaluate_for(&item, Some(confirmation)).allowed {
            return Err("protected candidate");
        }
        let key = if item.module == ModuleKind::Startup {
            item.id.0.clone()
        } else {
            canonical(&item)
        };
        if !seen.insert((key.clone(), item.reversibility)) {
            continue;
        }
        uninstall |= item.reversibility == Reversibility::InteractiveUninstaller;
        item.selected = true;
        items.push(item);
    }
    if uninstall && items.len() != 1 {
        return Err("uninstall must be separate");
    }
    Ok(DraftPlan {
        generation,
        version,
        items,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protection::evaluate;
    fn sample(path: &str) -> CandidateItem {
        let mut i = CandidateItem::new(CandidateId(path.into()), ModuleKind::Clean, "temp".into());
        i.display_path = path.into();
        i.size = SizeMetrics::new(1, 1, 1, false, false);
        i.rule_version = "clean/v1/temp".into();
        i.risk = RiskLevel::Low;
        i.reversibility = Reversibility::Quarantine;
        i
    }
    #[test]
    fn high_risk_is_single_item_only_and_keeps_all_protection_checks() {
        let generation = ScanGeneration(1);
        let mut high = sample(r"D:\Cache\x.tmp");
        high.risk = RiskLevel::High;
        let low = sample(r"D:\Cache\other.tmp");
        let mut s = Selection::default();
        s.refresh(generation, false);
        s.select(high.id.clone(), None);
        let second = |version| Confirmation::HighRisk {
            generation,
            version,
            id: &high.id,
        };
        let catalog = std::slice::from_ref(&high);
        assert!(!evaluate(&high).allowed);
        assert!(preview_high(generation, s.version(), catalog, &high.id).is_ok());
        assert!(draft(generation, s.version(), catalog, &s.ids).is_err());
        assert!(s.confirm(generation, false, s.version(), catalog).is_err());
        for change in [
            |i: &mut CandidateItem| i.risk = RiskLevel::Protected,
            |i: &mut CandidateItem| i.reversibility = Reversibility::ReadOnly,
            |i: &mut CandidateItem| i.protected_reason = Some("blocked".into()),
            |i: &mut CandidateItem| i.display_path = r"C:\Windows\System32\x.tmp".into(),
            |i: &mut CandidateItem| i.rule_version.clear(),
            |i: &mut CandidateItem| i.requires_admin = true,
            |i: &mut CandidateItem| i.size.hard_link_count = 2,
        ] {
            let mut blocked = high.clone();
            change(&mut blocked);
            assert!(
                s.confirm(generation, false, second(s.version()), &[blocked])
                    .is_err()
            );
        }
        let stale = second(s.version());
        s.select(low.id.clone(), None);
        assert!(
            s.confirm(
                generation,
                false,
                second(s.version()),
                &[high.clone(), low.clone()]
            )
            .is_err()
        );
        s.deselect(&low.id);
        assert!(s.confirm(generation, false, stale, catalog).is_err());
        let plan = s
            .confirm(generation, false, second(s.version()), catalog)
            .unwrap();
        assert_eq!(plan.items()[0].id, high.id);
        assert!(plan.allows_item(&plan.items()[0]));
        assert!(!plan.allows_item(&low));
        assert!(s.ids.is_empty());
    }
    #[test]
    fn priority() {
        for name in [
            "Windows\\System32",
            "repo\\.git",
            "project\\Cargo.toml",
            "a.db",
            "a.sqlite",
            "a-wal",
            "backup",
            "signed-release",
            "x.bak",
            ".ssh",
            ".aws",
            ".gnupg",
            "HY_MES",
            "Bidsys-test",
            ".codex",
            "orca",
            "Kleno\\quarantine",
            "..",
            "x:ads",
        ] {
            let mut i = sample(&format!("C:\\{name}\\x.tmp"));
            i.protected_reason = Some("context".into());
            assert_eq!(evaluate(&i).reason.as_deref(), Some("HardDeny"), "{name}");
        }
        let mut i = sample("D:\\cache\\x.tmp");
        i.rule_version.clear();
        assert_eq!(evaluate(&i).reason.as_deref(), Some("UnknownDeny"));
        i.reversibility = Reversibility::ReadOnly;
        assert_eq!(evaluate(&i).reason.as_deref(), Some("ProtectedContext"));
        assert!(draft(ScanGeneration(1), PlanVersion(1), &[i.clone()], &[i.id]).is_err());
    }
    #[test]
    fn invalidation_and_identity() {
        let a = sample("D:\\Cache\\x.tmp");
        let mut b = sample("D:\\cache\\y.tmp");
        b.module = ModuleKind::Disk;
        let mut s = Selection::default();
        let g = ScanGeneration(1);
        s.refresh(g, false);
        for i in [&a, &b, &a] {
            s.select(i.id.clone(), Some((1, [2; 16])))
        }
        let cat = [a.clone(), b];
        assert_eq!(
            s.confirm(g, false, s.version(), &cat)
                .unwrap()
                .items()
                .len(),
            1
        );
        for (generation, admin) in [(g, true), (ScanGeneration(2), true)] {
            s.select(a.id.clone(), None);
            assert!(s.confirm(generation, admin, s.version(), &cat).is_err());
            assert!(s.ids.is_empty());
        }
    }
    #[test]
    fn install_conflict() {
        let mut app = sample("D:\\App");
        app.module = ModuleKind::Uninstall;
        app.rule_version = "uninstall/v1".into();
        app.reversibility = Reversibility::InteractiveUninstaller;
        let file = sample("D:\\app\\cache\\a.tmp");
        let ids = [app.id.clone(), file.id.clone()];
        assert!(draft(ScanGeneration(1), PlanVersion(2), &[app, file], &ids).is_err());
    }
}

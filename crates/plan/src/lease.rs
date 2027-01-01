// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::*;
use std::collections::HashMap;
pub type Dependencies = HashMap<ModuleKind, ScanGeneration>;
#[derive(Debug, PartialEq, Eq)]
pub struct ExecutionLease {
    pub generation: ScanGeneration,
    pub version: PlanVersion,
    pub dependencies: Dependencies,
    pub revision: u32,
    pub family: OperationFamily,
    status: ExecutionPhase,
}
#[derive(Default)]
pub struct Leases {
    generation: ScanGeneration,
    version: PlanVersion,
    revision: u32,
    dependencies: Dependencies,
    draft: Option<ExecutionLease>,
    issued: HashMap<(ScanGeneration, PlanVersion), ExecutionLease>,
}
impl Leases {
    pub fn refresh(
        &mut self,
        deps: Dependencies,
        revision: u32,
    ) -> Result<ScanGeneration, &'static str> {
        if self.dependencies != deps || self.revision != revision {
            self.draft = None;
            self.generation.0 = self
                .generation
                .0
                .checked_add(1)
                .ok_or("generation exhausted")?;
            self.dependencies = deps;
            self.revision = revision;
        }
        Ok(self.generation)
    }
    pub fn preview(&mut self, family: OperationFamily) -> Result<&ExecutionLease, &'static str> {
        self.draft = None;
        if self.revision == 0 || self.dependencies.is_empty() {
            return Err("missing dependencies");
        }
        self.version.0 = self.version.0.checked_add(1).ok_or("version exhausted")?;
        Ok(self.draft.insert(ExecutionLease {
            generation: self.generation,
            version: self.version,
            dependencies: self.dependencies.clone(),
            revision: self.revision,
            family,
            status: ExecutionPhase::AwaitingAck,
        }))
    }
    pub fn cancel_draft(&mut self) {
        self.draft = None
    }
    pub fn lookup(&self, g: ScanGeneration, v: PlanVersion) -> Option<&ExecutionLease> {
        self.issued.get(&(g, v))
    }
    /// Only the caller receiving Some owns execution. Repeats query lookup().
    pub fn start(
        &mut self,
        g: ScanGeneration,
        v: PlanVersion,
        authorize: impl FnOnce(&ExecutionLease) -> bool,
    ) -> Result<Option<&ExecutionLease>, &'static str> {
        if self.lookup(g, v).is_some() {
            return Ok(None);
        }
        if self
            .issued
            .values()
            .any(|l| l.status == ExecutionPhase::Running)
        {
            return Err("busy");
        }
        let mut l = self.draft.take().ok_or("stale")?;
        if (l.generation, l.version) != (g, v) || !authorize(&l) {
            return Err("denied");
        }
        l.status = ExecutionPhase::Running;
        Ok(Some(self.issued.entry((g, v)).or_insert(l)))
    }
    pub fn finish(
        &mut self,
        g: ScanGeneration,
        v: PlanVersion,
        status: ExecutionPhase,
    ) -> Result<(), &'static str> {
        let l = self.issued.get_mut(&(g, v)).ok_or("unknown lease")?;
        if l.status != ExecutionPhase::Running
            || matches!(
                status,
                ExecutionPhase::Running | ExecutionPhase::AwaitingAck | ExecutionPhase::Draft
            )
        {
            return Err("invalid transition");
        }
        l.status = status;
        Ok(())
    }
}
#[test]
fn combined_and_single_use() {
    let mut book = Leases::default();
    let deps = Dependencies::from([
        (ModuleKind::Clean, ScanGeneration(1)),
        (ModuleKind::Disk, ScanGeneration(4)),
    ]);
    let g = book.refresh(deps.clone(), 1).unwrap();
    let v = book.preview(OperationFamily::Regular).unwrap().version;
    assert!(book.start(g, v, |_| true).unwrap().is_some());
    let v2 = book.preview(OperationFamily::Purge).unwrap().version;
    assert!(book.start(g, v, |_| panic!()).unwrap().is_none());
    book.finish(g, v, ExecutionPhase::Completed).unwrap();
    book.refresh(deps, 2).unwrap();
    assert!(book.start(g, v2, |_| true).is_err());
    assert_eq!(book.lookup(g, v).unwrap().status, ExecutionPhase::Completed);
}
pub enum HistoryPlan {
    Restore(RestorePlan),
    Purge(PurgePlan),
    Rollback(RollbackPlan),
}
impl ExecutionLease {
    pub fn status(&self) -> ExecutionPhase {
        self.status
    }
    /// Called inside start's authorization callback after verifying the catalog and native consent.
    pub fn history(
        &self,
        ids: Vec<CandidateId>,
        verify: impl FnOnce(&[CandidateId]) -> bool,
    ) -> Result<HistoryPlan, &'static str> {
        if self.status != ExecutionPhase::AwaitingAck || ids.iter().any(|id| id.0.is_empty()) {
            return Err("invalid history scope");
        }
        let g = self.generation;
        let v = self.version;
        match self.family {
            OperationFamily::Restore => {
                RestorePlan::issue(g, v, ids, verify).map(HistoryPlan::Restore)
            }
            OperationFamily::Purge => PurgePlan::issue(g, v, ids, verify).map(HistoryPlan::Purge),
            OperationFamily::Rollback => {
                RollbackPlan::issue(g, v, ids, verify).map(HistoryPlan::Rollback)
            }
            _ => Err("wrong operation family"),
        }
    }
}

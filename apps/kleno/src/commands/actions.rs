// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use ActionKind::*;
use ex::{
    quarantine::{State, Vault},
    startup::{self as control, Backups},
};
use kleno_plan::policy::{Evidence, evaluate};
use plans::{Draft, Job, Record};
fn vault(c: &Config, p: &SessionPermit, f: &FileProof) -> Res<Vault> {
    let mut used = 0u64;
    for root in inventory::roots(c, "vault")? {
        for e in Vault::open(&root)
            .and_then(|v| v.list())
            .map_err(|_| NeedsReview)?
        {
            match e.state {
                State::Committed => used = used.checked_add(e.allocated).ok_or(Quota)?,
                State::Pending | State::Restored => {}
                _ => return Err(NeedsReview),
            }
        }
    }
    if !ex::quarantine::within_quota(used, f.allocated_bytes, c.policy.quota_bytes) {
        return Err(Quota);
    }
    if let Some(v) = c
        .policy
        .vaults
        .iter()
        .find(|v| v.volume_guid == f.volume_guid)
    {
        Vault::open(&inventory::active(c, &v.store_id)?)
    } else {
        Vault::initialize(p, None)
    }
    .map_err(|_| Protected)
}
fn backup(c: &Config, p: &SessionPermit) -> Res<Backups> {
    let id = &c.settings.backup.root;
    if id.0 == "local" {
        Backups::initialize(p, None)
    } else {
        Backups::open(&inventory::active(c, id)?)
    }
    .map_err(|_| BackupFailed)
}
fn check(c: &Config, d: &Draft, r: &Record, i: &CandidateItem) -> ProtectionDecision {
    let context_safe = catalog::valid(&c.policy, &r.file)
        && r.target
            .as_ref()
            .is_none_or(|t| catalog::valid(&c.policy, t));
    evaluate(
        &c.policy,
        i,
        &Evidence {
            file: &r.file,
            context_safe,
            wsl_complete: context_safe,
            apps: &[],
        },
        d.confirmation(&i.id),
    )
}
fn error(e: ex::Error) -> AppErrorCode {
    match e {
        ex::Error::Denied => Protected,
        ex::Error::Conflict => Conflict,
        _ => NeedsReview,
    }
}
pub(super) fn apply(
    c: &Config,
    d: &Draft,
    plan: Option<&ConfirmedPlan>,
    job: &Job,
    i: &PlanReviewItem,
    p: &SessionPermit,
    batch: u128,
) -> Res<()> {
    let g = d.review.generation;
    let v = d.review.plan_version;
    let ids = vec![i.id.clone()];
    match job {
        Job::Candidate(r) => {
            let req = ex::Request {
                plan: plan.ok_or(Protected)?,
                current: (g, v),
                id: &i.id,
                permit: p,
                revalidate: &|item| check(c, d, r, item),
            };
            let f = &r.file;
            if !(req.revalidate)(&r.item).allowed {
                return Err(Protected);
            }
            match r.action {
                QuarantineIsolate => {
                    vault(c, p, f)?.isolate(&req, f, batch, c.settings.quarantine.retention_days)
                }
                StartupLinkToggle => control::link::disable(
                    &req,
                    &vault(c, p, f)?,
                    f,
                    r.target.as_ref().ok_or(Protected)?,
                    batch,
                ),
                StartupRunToggle => control::run::disable(
                    &req,
                    &backup(c, p)?,
                    &r.key,
                    f,
                    &serde_json::from_value::<Vec<u8>>(r.expected[0].clone())
                        .map_err(|_| Protected)?,
                    r.expected[1].as_u64().ok_or(Protected)? as u32,
                ),
                StartupTaskToggle => {
                    control::task::disable(&req, &backup(c, p)?, &r.key, f, &r.expected)
                }
                _ => return Err(Protected),
            }
            .map(drop)
            .map_err(error)
        }
        Job::Vault(e) => {
            let root = Vault::open(&e.root).map_err(error)?;
            let verify = |ids: &[CandidateId]| ids == [e.view.id.clone()] && e.view.risk == i.risk;
            let live = |entry: &ex::quarantine::Entry| {
                entry.identity() == &e.identity
                    && entry.original() == e.view.original_path
                    && inventory::allowed_path(c, entry)
            };
            match i.action {
                QuarantineRestore => {
                    let plan = RestorePlan::issue(g, v, ids, verify).map_err(|_| Protected)?;
                    restored(root.restore(p, plan, live))
                }
                QuarantinePurge => {
                    let plan = PurgePlan::issue(g, v, ids, verify).map_err(|_| Protected)?;
                    let result = root.purge(p, plan, live).map_err(error)?;
                    // A missing leaf alone cannot establish freed bytes.
                    if result == [State::Pending] {
                        Err(Unsupported)
                    } else {
                        Err(NeedsReview)
                    }
                }
                _ => Err(Protected),
            }
        }
        Job::Backup(b) => {
            let plan = RollbackPlan::issue(g, v, ids, |ids| {
                b.view.can_rollback && ids == [b.view.id.clone()]
            })
            .map_err(|_| Protected)?;
            let f = b.target.as_ref().ok_or(Protected)?;
            let live = |t: &FileProof| catalog::valid(&c.policy, t);
            match i.action {
                StartupLinkToggle => restored(control::link::restore(
                    p,
                    &Vault::open(&b.root).map_err(error)?,
                    plan,
                    f,
                    |e| inventory::allowed_path(c, e) && live(f),
                )),
                StartupRunToggle => {
                    control::run::restore(p, &Backups::open(&b.root).map_err(error)?, plan, f, live)
                        .map_err(error)
                }
                StartupTaskToggle => control::task::restore(
                    p,
                    &Backups::open(&b.root).map_err(error)?,
                    plan,
                    f,
                    live,
                )
                .map_err(error),
                _ => Err(Protected),
            }
        }
    }
}
fn restored(v: ex::Result<Vec<State>>) -> Res<()> {
    if v.map_err(error)? == [State::Restored] {
        Ok(())
    } else {
        Err(Conflict)
    }
}

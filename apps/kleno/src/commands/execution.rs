// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use ExecutionPhase::{AwaitingAck, Completed, Partial, Running};
use plans::{Draft, Key};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Token {
    id: CandidateId,
    token: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Execute {
    generation: ScanGeneration,
    plan_version: PlanVersion,
    #[serde(default)]
    acks: Vec<Token>,
}
fn authorized(d: &Draft, acks: &[Token]) -> bool {
    let required = d.review.items.iter().filter(|i| i.requires_ack);
    required.clone().count() == acks.len()
        && required.into_iter().all(|i| {
            acks.iter().any(|a| {
                a.id == i.id
                    && d.tokens
                        .get(&a.id)
                        .is_some_and(|(t, start)| t == &a.token && start.elapsed().as_secs() < 60)
            })
        })
}
fn report(k: Key, d: &Draft, phase: ExecutionPhase) -> ExecutionReport {
    ExecutionReport {
        generation: k.generation,
        plan_version: k.plan_version,
        phase,
        total: d.review.totals.count,
        items: vec![],
        batch_id: None,
        invalidated_sources: vec![],
    }
}
pub(super) fn status(h: &Host, k: Key, cancel: bool) -> Res<Value> {
    let mut s = h.lock()?;
    if let Some(r) = s.write.reports.get(&k).cloned() {
        if cancel && r.phase == Running {
            s.write.cancel = true
        }
        return output(r);
    }
    let d = s
        .write
        .draft
        .as_ref()
        .filter(|d| d.matches(k, s.config.settings.revision))
        .ok_or(Stale)?;
    let r = report(
        k,
        d,
        if cancel {
            ExecutionPhase::Cancelled
        } else {
            AwaitingAck
        },
    );
    if cancel {
        s.write.draft = None;
        s.write.reports.insert(k, r.clone());
    }
    output(r)
}
pub(super) fn execute(h: &Host, r: Execute) -> Res<Value> {
    let k = Key {
        generation: r.generation,
        plan_version: r.plan_version,
    };
    let prompt = {
        let s = h.lock()?;
        if let Some(r) = s.write.reports.get(&k) {
            return output(r);
        }
        s.writable()?;
        let d = s
            .write
            .draft
            .as_ref()
            .filter(|d| d.matches(k, s.config.settings.revision))
            .ok_or(Stale)?;
        if !authorized(d, &r.acks) {
            return Err(AckRequired);
        }
        (d.review.family == OperationFamily::Regular).then(|| plans::summary(&d.review))
    };
    if let Some(text) = prompt
        && let Err(e) = settings::approve(h, &text)
    {
        if e == AppErrorCode::Cancelled {
            return status(h, k, true);
        }
        return Err(e);
    }
    let (mut d, mut c, mut result) = {
        let mut s = h.lock()?;
        if let Some(r) = s.write.reports.get(&k) {
            return output(r);
        }
        s.writable()?;
        let d = s
            .write
            .draft
            .as_ref()
            .filter(|d| d.matches(k, s.config.settings.revision))
            .ok_or(Stale)?;
        if !authorized(d, &r.acks) {
            return Err(AckRequired);
        }
        let d = s.write.draft.take().ok_or(Stale)?;
        let result = report(k, &d, Running);
        s.running = true;
        s.write.cancel = false;
        s.write.reports.insert(k, result.clone());
        (d, s.config.clone(), result)
    };
    c.policy.temp_cutoff_ms = clean::temp_cutoff(now(), c.settings.scan.temp_age_days);
    let run = run(h, k, &mut d, &c, &mut result);
    let mut s = h.lock()?;
    s.running = false;
    if run.is_err() {
        result.phase = ExecutionPhase::NeedsReview
    }
    result.invalidated_sources = vec!["all".into()];
    s.generations.clear();
    s.write.records.clear();
    s.locks.clear();
    s.write.reports.insert(k, result.clone());
    output(result)
}
fn run(h: &Host, k: Key, d: &mut Draft, c: &Config, r: &mut ExecutionReport) -> Res<()> {
    use ExecutionOutcomeKind as O;
    let p = c.profile()?;
    let _lock = p
        .exclusive(&c.permit(ActionKind::SettingsSave)?)
        .map_err(|_| Busy)?;
    let batch = ex::store::random().map_err(|_| Protected)?;
    let number = u128::from_str_radix(&batch, 16).map_err(|_| Protected)?;
    let plan = d
        .plan
        .take()
        .map(|p| p.confirm(d.confirmation(&d.review.items[0].id)))
        .transpose()
        .map_err(|_| Protected)?;
    let mut stop = false;
    for (j, i) in d.jobs.iter().zip(&d.review.items) {
        let mut outcome = O::Cancelled;
        let mut message = "已停止，未开始";
        if !stop && !h.lock()?.write.cancel {
            let permit = c.permit(i.action)?;
            let log = |outcome| {
                p.log(
                    &permit,
                    AuditEntryView {
                        timestamp_ms: now(),
                        batch_id: Some(CandidateId(batch.clone())),
                        action: i.action,
                        outcome,
                        count: 1,
                        bytes: i.allocated_bytes,
                        reason_code: None,
                        mode: c.policy.mode,
                    },
                )
            };
            log(O::Unverified).map_err(|_| NeedsReview)?;
            match actions::apply(c, d, plan.as_ref(), j, i, &permit, number) {
                Ok(()) => {
                    outcome = O::Succeeded;
                    message = "操作完成";
                    if i.action == ActionKind::QuarantineIsolate {
                        r.batch_id = Some(CandidateId(batch.clone()))
                    }
                }
                Err(Unsupported) => {
                    outcome = O::Unverified;
                    message = "已提交清除，实际释放待核验"
                }
                Err(Quota) => {
                    outcome = O::Blocked;
                    message = "隔离仓配额不足";
                    stop = true
                }
                Err(Protected | Conflict) => {
                    outcome = O::Blocked;
                    message = "保护范围、文件身份或目标状态已变化";
                    stop = true
                }
                Err(_) => {
                    outcome = O::Unverified;
                    message = "请核对历史记录与实际状态";
                    stop = true
                }
            }
            if log(outcome).is_err() {
                outcome = O::Unverified;
                message = "审计未完成，请核对实际状态";
                stop = true
            }
        }
        r.items.push(ExecutionResultItem {
            id: i.id.clone(),
            outcome,
            message: message.into(),
            reclaimed_bytes: 0,
        });
        h.lock()?.write.reports.insert(k, r.clone());
    }
    r.phase = if r.items.iter().any(|i| i.outcome == O::Unverified) {
        ExecutionPhase::NeedsReview
    } else if stop {
        Partial
    } else if r.items.iter().any(|i| i.outcome == O::Cancelled) {
        ExecutionPhase::Cancelled
    } else {
        Completed
    };
    Ok(())
}
pub(super) fn reveal(h: &Host, r: RevealTarget) -> Res<Value> {
    let mut s = h.lock()?;
    s.writable()?;
    s.current("disk", r.generation)?;
    if now().saturating_sub(s.write.last_reveal) < 1000 {
        return Err(Busy);
    }
    let f = s.write.disk.get(&r.id).ok_or(Stale)?.clone();
    s.write.last_reveal = now();
    let c = s.config.clone();
    drop(s);
    let permit = c.permit(ActionKind::RevealInExplorer)?;
    ex::reveal::reveal(&permit, f, |f| {
        catalog::valid(&c.policy, f)
            && h.lock()
                .is_ok_and(|s| s.current("disk", r.generation).is_ok() && s.writable().is_ok())
    })
    .map_err(|_| Protected)?;
    Ok(Value::Null)
}
#[test]
fn acknowledgments_bind_target_revision_and_deadline() {
    use std::time::{Duration, Instant};
    let h = Host::new(true);
    let mut s = h.lock().unwrap();
    let key = Key {
        generation: ScanGeneration(1),
        plan_version: PlanVersion(2),
    };
    let id = CandidateId("sample".into());
    let token = Token {
        id: id.clone(),
        token: "synthetic".into(),
    };
    let item = PlanReviewItem {
        id: id.clone(),
        action: ActionKind::QuarantinePurge,
        label: "sample".into(),
        risk: RiskLevel::High,
        reversible: false,
        allocated_bytes: 5,
        blocked_reason: None,
        requires_ack: true,
    };
    let review = PlanReview {
        generation: key.generation,
        plan_version: key.plan_version,
        family: OperationFamily::Purge,
        items: vec![item],
        totals: PlanReviewTotals {
            count: 1,
            allocated_bytes: 5,
            reclaimable_bytes: 5,
            immediate_release_bytes: 0,
        },
        warnings: vec![],
        expires_at_ms: now() + 300000,
    };
    let revision = s.config.settings.revision;
    let mut d = Draft {
        review,
        jobs: vec![],
        plan: None,
        revision,
        tokens: HashMap::new(),
        created: Instant::now(),
    };
    assert!(!authorized(&d, &[]));
    assert!(!d.matches(
        Key {
            generation: ScanGeneration(2),
            ..key
        },
        revision
    ));
    assert!(!d.matches(key, 0));
    d.tokens
        .insert(id.clone(), (token.token.clone(), Instant::now()));
    assert!(authorized(&d, std::slice::from_ref(&token)));
    assert!(!authorized(
        &d,
        &[Token {
            id: CandidateId("other".into()),
            token: token.token.clone()
        }]
    ));
    d.tokens.get_mut(&id).unwrap().1 -= Duration::from_secs(61);
    assert!(!authorized(&d, &[token]));
    s.write.draft = Some(d);
    drop(s);
    let cancelled = status(&h, key, true).unwrap();
    assert!(h.lock().unwrap().write.draft.is_none());
    assert_eq!(status(&h, key, false).unwrap(), cancelled);
    assert_eq!(
        execute(
            &h,
            Execute {
                generation: key.generation,
                plan_version: key.plan_version,
                acks: vec![]
            }
        )
        .unwrap(),
        cancelled
    );
}

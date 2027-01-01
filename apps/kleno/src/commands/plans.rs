// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use OperationFamily::*;
use inventory::{Backup, Stored};
use kleno_plan::selection;
use std::{collections::HashSet, time::Instant};
#[derive(Clone)]
pub(super) struct Record {
    pub source: &'static str,
    pub g: ScanGeneration,
    pub item: CandidateItem,
    pub file: FileProof,
    pub target: Option<FileProof>,
    pub action: ActionKind,
    pub key: String,
    pub expected: Value,
}
#[derive(Clone)]
pub(super) enum Job {
    Candidate(Box<Record>),
    Vault(Stored),
    Backup(Backup),
}
#[derive(Deserialize, Clone, Copy, Hash, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Key {
    pub generation: ScanGeneration,
    pub plan_version: PlanVersion,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Build {
    items: Vec<ItemRef>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Ack {
    id: CandidateId,
    generation: ScanGeneration,
    plan_version: PlanVersion,
}
pub(super) struct Draft {
    pub review: PlanReview,
    pub jobs: Vec<Job>,
    pub plan: Option<DraftPlan>,
    pub revision: u32,
    pub tokens: HashMap<CandidateId, (String, Instant)>,
    pub(super) created: Instant,
}
impl Draft {
    pub fn matches(&self, k: Key, rev: u32) -> bool {
        self.review.generation == k.generation
            && self.review.plan_version == k.plan_version
            && self.revision == rev
            && self.created.elapsed().as_secs() < 300
            && now() < self.review.expires_at_ms
    }
    pub fn confirmation<'a>(&self, id: &'a CandidateId) -> Confirmation<'a> {
        if self.review.family == HighRisk {
            Confirmation::HighRisk {
                generation: self.review.generation,
                version: self.review.plan_version,
                id,
            }
        } else {
            Confirmation::Regular(self.review.plan_version)
        }
    }
}
pub(super) fn build(h: &Host, r: Build) -> Res<Value> {
    let mut s = h.lock()?;
    s.writable()?;
    s.write.draft = None;
    if r.items.is_empty() || r.items.len() > 512 {
        return Err(InvalidRequest);
    }
    let mut jobs = vec![];
    let mut items = vec![];
    let mut ids = vec![];
    let mut seen = HashSet::new();
    for a in r.items {
        let rec = s
            .write
            .records
            .get(&a.id)
            .filter(|r| r.g == a.generation)
            .ok_or(Stale)?;
        s.current(rec.source, rec.g)?;
        if !seen.insert((
            rec.action,
            rec.file.volume_serial,
            rec.file.file_id,
            rec.key.to_lowercase(),
        )) {
            return Err(Conflict);
        }
        jobs.push(Job::Candidate(Box::new(rec.clone())));
        ids.push(a.id);
        items.push(rec.item.clone())
    }
    let g = s.issue()?;
    let v = PlanVersion(g.0);
    let (family, plan) = if items.len() == 1 && items[0].risk == RiskLevel::High {
        (HighRisk, selection::preview_high(g, v, &items, &ids[0]))
    } else {
        (Regular, selection::draft(g, v, &items, &ids))
    };
    let plan = plan.map_err(|_| Protected)?;
    if plan.items.len() != jobs.len() {
        return Err(Conflict);
    }
    freeze(&mut s, g, family, jobs, Some(plan))
}
pub(super) fn history(h: &Host, a: ItemRef, family: OperationFamily) -> Res<Value> {
    let mut s = h.lock()?;
    s.writable()?;
    s.write.draft = None;
    let jobs = if family == Rollback {
        s.current("backup", a.generation)?;
        s.write
            .backups
            .iter()
            .filter(|b| b.view.can_rollback && b.view.id == a.id)
            .cloned()
            .map(Job::Backup)
            .collect()
    } else {
        s.current("vault", a.generation)?;
        s.write
            .entries
            .iter()
            .filter(|e| {
                let v = &e.view;
                let member = a.id == v.id || a.id == v.batch_id;
                if family == Restore {
                    member && v.can_restore
                } else {
                    v.can_purge
                        && (member
                            || a.id.0 == "vault:all"
                            || a.id.0 == "vault:expired" && v.expires_at_ms <= now())
                }
            })
            .cloned()
            .map(Job::Vault)
            .collect()
    };
    let g = s.issue()?;
    freeze(&mut s, g, family, jobs, None)
}
fn row(j: &Job, family: OperationFamily) -> PlanReviewItem {
    use ActionKind::*;
    let (id, label, action, risk, allocated_bytes) = match j {
        Job::Candidate(r) => (
            &r.item.id,
            format!("{} · {}", r.item.display_name, r.item.display_path),
            r.action,
            r.item.risk,
            r.item.size.allocated_bytes,
        ),
        Job::Vault(e) => (
            &e.view.id,
            e.view.original_path.clone(),
            if family == Restore {
                QuarantineRestore
            } else {
                QuarantinePurge
            },
            e.view.risk,
            e.view.allocated_bytes,
        ),
        Job::Backup(b) => (
            &b.view.id,
            format!(
                "{} · {}",
                b.view.label,
                b.target
                    .as_ref()
                    .map(|f| f.final_path.display().to_string())
                    .unwrap_or_default()
            ),
            match b.view.kind {
                StartupProofKind::Run => StartupRunToggle,
                StartupProofKind::Task => StartupTaskToggle,
                StartupProofKind::Link => StartupLinkToggle,
            },
            RiskLevel::Medium,
            0,
        ),
    };
    PlanReviewItem {
        id: id.clone(),
        label,
        action,
        risk,
        reversible: family != Purge,
        allocated_bytes,
        blocked_reason: None,
        requires_ack: risk == RiskLevel::High,
    }
}
fn freeze(
    s: &mut Session,
    g: ScanGeneration,
    family: OperationFamily,
    jobs: Vec<Job>,
    plan: Option<DraftPlan>,
) -> Res<Value> {
    if jobs.is_empty() || jobs.len() > 4096 {
        return Err(Protected);
    }
    let mut seen = HashSet::new();
    let mut items = Vec::new();
    let mut allocated_bytes = 0u64;
    let mut reclaimable_bytes = 0u64;
    for j in &jobs {
        let r = row(j, family);
        if !seen.insert(r.id.clone()) || !s.config.policy.allowed_actions.contains(&r.action) {
            return Err(Protected);
        }
        allocated_bytes = allocated_bytes
            .checked_add(r.allocated_bytes)
            .ok_or(Quota)?;
        if matches!(
            r.action,
            ActionKind::QuarantineIsolate | ActionKind::QuarantinePurge
        ) {
            reclaimable_bytes += r.allocated_bytes
        }
        items.push(r)
    }
    if family == Purge {
        items.last_mut().ok_or(Protected)?.requires_ack = true
    }
    let totals = PlanReviewTotals {
        count: items.len() as u32,
        allocated_bytes,
        reclaimable_bytes,
        immediate_release_bytes: 0,
    };
    let review = PlanReview {
        generation: g,
        plan_version: PlanVersion(g.0),
        family,
        items,
        totals,
        warnings: vec![],
        expires_at_ms: now() + 300000,
    };
    let v = output(&review)?;
    s.write.draft = Some(Draft {
        review,
        jobs,
        plan,
        revision: s.config.settings.revision,
        tokens: HashMap::new(),
        created: Instant::now(),
    });
    Ok(v)
}
pub(super) fn summary(r: &PlanReview) -> String {
    let mut text = format!(
        "核对 {} 项，共 {} 字节。\n",
        r.totals.count, r.totals.allocated_bytes
    );
    for i in r.items.iter().take(10) {
        text += &format!("{}\n", label(i, r.family))
    }
    if r.items.len() > 10 {
        text += "其余项目见冻结清单。\n"
    }
    if r.family == Purge {
        text += "永久清除整个核对集合，不可恢复！"
    }
    text
}
fn label(i: &PlanReviewItem, family: OperationFamily) -> String {
    use ActionKind::*;
    let verb = match (family, i.action) {
        (Rollback, _) => "恢复启动配置",
        (_, QuarantineIsolate) => "同卷隔离",
        (_, QuarantineRestore) => "还原文件",
        (_, QuarantinePurge) => "永久删除（不可恢复）",
        _ => "备份并停用启动项",
    };
    let risk = match i.risk {
        RiskLevel::High => "高",
        RiskLevel::Medium => "中",
        _ => "低",
    };
    format!(
        "{verb} · {risk}风险 · {}",
        i.label.replace(['\r', '\n'], " ")
    )
}
pub(super) fn ack(h: &Host, r: Ack) -> Res<Value> {
    let k = Key {
        generation: r.generation,
        plan_version: r.plan_version,
    };
    let review = {
        let s = h.lock()?;
        s.writable()?;
        s.write
            .draft
            .as_ref()
            .filter(|d| d.matches(k, s.config.settings.revision))
            .ok_or(Stale)?
            .review
            .clone()
    };
    let item = review
        .items
        .iter()
        .find(|i| i.id == r.id && i.requires_ack)
        .ok_or(AckRequired)?;
    if item.risk == RiskLevel::High {
        settings::approve(h, &label(item, review.family))?
    }
    if review.family == Purge && review.items.last().is_some_and(|i| i.id == r.id) {
        settings::approve(h, &summary(&review))?
    }
    let mut s = h.lock()?;
    s.writable()?;
    let rev = s.config.settings.revision;
    let d = s
        .write
        .draft
        .as_mut()
        .filter(|d| d.matches(k, rev))
        .ok_or(Stale)?;
    let token = ex::store::random().map_err(|_| Protected)?;
    d.tokens
        .insert(r.id.clone(), (token.clone(), Instant::now()));
    output(HighRiskAckTokenView {
        id: r.id,
        token,
        expires_at_ms: (now() + 60000).min(review.expires_at_ms),
    })
}

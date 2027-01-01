// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::*;
use std::collections::{HashMap, HashSet};

pub(crate) mod rules;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    Temp,
    SystemTemp,
    Local,
    Roaming,
    Home,
    Project,
    Downloads,
    Recent,
    Pip,
    Uv,
    Npm,
    Bun,
}

#[derive(Default)]
pub struct CandidateEvidence {
    pub modified_ms: Option<u64>,
    pub verified_rebuild: bool,
    pub standalone_unsigned: bool,
    pub verified_recent_project: bool,
    pub active: bool,
}

mod policy;
pub mod protection;
pub mod wsl;
#[cfg(test)]
use policy::known_roots;
pub use policy::{CleanReport, scan, scan_catalog, scan_with_policy, temp_cutoff};
pub use protection::ScanFs;

#[cfg(test)]
fn scan_with(
    generation: ScanGeneration,
    fs: &dyn VirtualFs,
    roots: &[(Scope, String)],
    cutoff_ms: Option<u64>,
    evidence: impl Fn(&str) -> CandidateEvidence,
) -> CleanScanSnapshot {
    collect(generation, fs, roots, cutoff_ms, |path, _, _, _| {
        (evidence(path), None)
    })
}

fn collect(
    generation: ScanGeneration,
    fs: &dyn VirtualFs,
    roots: &[(Scope, String)],
    cutoff_ms: Option<u64>,
    mut evidence: impl FnMut(
        &str,
        &str,
        &SizeMetrics,
        &CandidateId,
    ) -> (CandidateEvidence, Option<&'static str>),
) -> CleanScanSnapshot {
    let mut out = CleanScanSnapshot {
        generation,
        ..Default::default()
    };
    let mut seen = HashSet::new();
    let mut scanned = HashSet::new();
    for (scope, root) in roots {
        let root = root.trim_end_matches('\\');
        if !rules::valid(root) {
            continue;
        }
        let prefix = format!("{}\\", root.to_lowercase());
        if !scanned.insert((*scope, prefix.clone())) {
            continue;
        }
        let Ok(paths) = fs.list(root) else { continue };
        let mut blocked = HashSet::new();
        let mut parents = HashSet::new();
        let mut sentinels = HashSet::new();
        for path in &paths {
            let key = path.to_lowercase();
            if let Some((repo, _)) = key.split_once("\\.git\\") {
                sentinels.insert(repo.to_owned());
            }
            for (i, _) in key.match_indices('\\').skip(1) {
                parents.insert(key[..i].to_owned());
            }
            if let Some((parent, name)) = key.trim_end_matches('\\').rsplit_once('\\') {
                if matches!(name, ".git" | ".kleno-protect" | "agents.md") {
                    sentinels.insert(parent.to_owned());
                } else if matches!(
                    name,
                    ".gitignore"
                        | "package.json"
                        | "pyproject.toml"
                        | "cargo.toml"
                        | "go.mod"
                        | "pom.xml"
                ) {
                    blocked.insert(parent.to_owned());
                }
            }
        }
        for path in paths {
            let key = path.to_lowercase();
            let Some(rel) = key.strip_prefix(&prefix) else {
                continue;
            };
            if !rules::valid(&key) || parents.contains(&key) || seen.contains(&key) {
                continue;
            }
            let Some(rule) = rules::classify(*scope, root, rel) else {
                continue;
            };
            let Ok(size) = fs.metrics(&path) else {
                continue;
            };
            let id = CandidateId(format!("clean:{}:{}", generation.0, out.candidates.len()));
            let (facts, denied) = evidence(&path, root, &size, &id);
            let project = key
                .match_indices('\\')
                .any(|(i, _)| blocked.contains(&key[..i]));
            let expired = matches!((facts.modified_ms,cutoff_ms),(Some(m),Some(c)) if m<c);
            let admin = *scope == Scope::SystemTemp
                || roots
                    .iter()
                    .any(|(s, r)| *s == Scope::SystemTemp && protection::below(&key, r));
            let reason = if admin {
                Some("系统临时目录需管理员权限，仅供查看")
            } else if denied.is_some() {
                denied
            } else if facts.active
                || wsl::is_wsl(&key)
                || rules::sensitive(&key)
                || project
                || key
                    .match_indices('\\')
                    .any(|(i, _)| sentinels.contains(&key[..i]))
            {
                Some("活动项目、哨兵或敏感数据")
            } else if size.hard_link_count != 1
                || size.is_cloud_placeholder
                || size.is_reparse_point
            {
                Some("链接、云占位或身份不明")
            } else {
                rule.reason(&facts, expired)
            };
            let mut item = CandidateItem::new(id, ModuleKind::Clean, rule.title.into());
            item.display_path = path;
            item.requires_admin = admin;
            item.size = size;
            item.risk = rule.risk;
            item.rule_version = format!("clean/v1/{}", rule.id);
            item.evidence = vec![format!("识别依据：规则根目录 {root}"), rule.detail];
            if let Some(m) = facts.modified_ms {
                item.evidence.push(format!(
                    "修改时间 {m} ms，过期界限 {}",
                    cutoff_ms.unwrap_or_default()
                ));
            }
            if let Some(reason) = reason {
                item.evidence.push(format!("限制原因：{reason}"));
                item.evidence
                    .push("可做的事：仅查看识别依据，不能隔离".into());
                item.protected_reason = Some(reason.into());
                item.size.reclaimable_bytes = 0;
                if !reason.starts_with("未验证") {
                    item.risk = RiskLevel::Protected;
                }
            } else {
                item.evidence
                    .push("可做的事：复核后同卷隔离，隔离不立即释放空间".into());
                item.reversibility = Reversibility::Quarantine;
            }
            if matches!(scope, Scope::Temp | Scope::SystemTemp) && !expired && denied.is_none() {
                continue;
            }
            seen.insert(key);
            let index = out
                .categories
                .iter()
                .position(|c| c.id == rule.id)
                .unwrap_or_else(|| {
                    out.categories.push(CleanCategorySummary {
                        id: rule.id.into(),
                        title: rule.title.into(),
                        candidate_ids: vec![],
                        reclaimable_bytes: 0,
                    });
                    out.categories.len() - 1
                });
            let group = &mut out.categories[index];
            group.candidate_ids.push(item.id.clone());
            group.reclaimable_bytes = group
                .reclaimable_bytes
                .saturating_add(item.size.reclaimable_bytes);
            out.candidates.push(item);
        }
    }
    out
}

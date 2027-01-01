// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::*;
use std::{
    collections::HashSet,
    env,
    time::{SystemTime, UNIX_EPOCH},
};

mod rules;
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

pub fn scan(generation: ScanGeneration, fs: &dyn VirtualFs) -> CleanScanSnapshot {
    use Scope::*;
    let mut roots = vec![];
    for (var, suffix, scope) in [
        ("TEMP", "", Temp),
        ("TMP", "", Temp),
        ("SystemRoot", r"\Temp", SystemTemp),
        ("LOCALAPPDATA", r"\Temp", Temp),
        ("LOCALAPPDATA", r"\Google\Chrome\User Data", Local),
        ("LOCALAPPDATA", r"\Microsoft\Edge\User Data", Local),
        ("LOCALAPPDATA", r"\Mozilla\Firefox\Profiles", Local),
        ("LOCALAPPDATA", r"\Netease\CloudMusic", Local),
        ("LOCALAPPDATA", r"\DingTalk", Local),
        ("LOCALAPPDATA", r"\Orca", Local),
        ("LOCALAPPDATA", r"\Notion", Local),
        ("APPDATA", r"\Code", Roaming),
        ("APPDATA", r"\Notion", Roaming),
        ("APPDATA", r"\Orca", Roaming),
        ("APPDATA", r"\DingTalk", Roaming),
        ("APPDATA", r"\Netease\CloudMusic", Roaming),
        ("LOCALAPPDATA", r"\pip\Cache", Pip),
        ("LOCALAPPDATA", r"\uv\cache", Uv),
        ("LOCALAPPDATA", r"\npm-cache\_cacache", Npm),
        ("USERPROFILE", r"\.bun\install\cache", Bun),
        ("PIP_CACHE_DIR", "", Pip),
        ("UV_CACHE_DIR", "", Uv),
        ("npm_config_cache", r"\_cacache", Npm),
        ("BUN_INSTALL_CACHE_DIR", "", Bun),
        ("USERPROFILE", r"\Downloads", Downloads),
        ("LOCALAPPDATA", r"\ms-playwright", Home),
        ("PLAYWRIGHT_BROWSERS_PATH", "", Home),
        ("APPDATA", r"\Microsoft\Windows\Recent", Recent),
    ] {
        if let Ok(base) = env::var(var) {
            roots.push((scope, format!("{}{suffix}", base.trim_end_matches('\\'))));
        }
    }
    if let Some(paths) = env::var_os("KLENO_PROJECT_ROOTS") {
        roots.extend(
            env::split_paths(&paths).filter_map(|p| Some((Project, p.to_str()?.to_owned()))),
        );
    }
    let cutoff = env::var("KLENO_EXPIRED_BEFORE_MS")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&v| {
            UNIX_EPOCH
                .checked_add(std::time::Duration::from_millis(v))
                .is_some_and(|t| t < SystemTime::now())
        });
    scan_with(generation, fs, &roots, cutoff, |path| {
        let modified_ms = cutoff.and_then(|_| {
            std::fs::symlink_metadata(path)
                .ok()?
                .modified()
                .ok()?
                .duration_since(UNIX_EPOCH)
                .ok()?
                .as_millis()
                .try_into()
                .ok()
        });
        CandidateEvidence {
            modified_ms,
            ..Default::default()
        }
    })
}

pub fn scan_with(
    generation: ScanGeneration,
    fs: &dyn VirtualFs,
    roots: &[(Scope, String)],
    cutoff_ms: Option<u64>,
    evidence: impl Fn(&str) -> CandidateEvidence,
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
        for path in &paths {
            let key = path.to_lowercase();
            if let Some((repo, _)) = key.split_once("\\.git\\") {
                blocked.insert(repo.to_owned());
            }
            for (i, _) in key.match_indices('\\').skip(1) {
                parents.insert(key[..i].to_owned());
            }
            if let Some((parent, name)) = key.rsplit_once('\\') {
                if matches!(
                    name,
                    ".git"
                        | ".gitignore"
                        | "package.json"
                        | "pyproject.toml"
                        | "cargo.toml"
                        | "agents.md"
                        | ".kleno-protect"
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
            let facts = evidence(&path);
            let project = key
                .match_indices('\\')
                .any(|(i, _)| blocked.contains(&key[..i]));
            let expired = matches!((facts.modified_ms,cutoff_ms),(Some(m),Some(c)) if m<c);
            let reason = if facts.active
                || rules::sensitive(&key)
                || (project && *scope != Scope::Project)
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
            let mut item = CandidateItem::new(
                CandidateId(format!("clean:{}:{}", generation.0, out.candidates.len())),
                ModuleKind::Clean,
                rule.title.into(),
            );
            item.display_path = path;
            item.requires_admin = *scope == Scope::SystemTemp
                || roots.iter().any(|(s, r)| {
                    *s == Scope::SystemTemp
                        && key
                            .starts_with(&format!("{}\\", r.trim_end_matches('\\').to_lowercase()))
                });
            item.size = size;
            item.risk = rule.risk;
            item.rule_version = format!("clean/v1/{}", rule.id);
            item.evidence = vec![format!("规则根目录 {root}"), rule.detail];
            if let Some(m) = facts.modified_ms {
                item.evidence
                    .push(format!("修改时间 {m} ms，过期界限 {cutoff_ms:?}"));
            }
            if let Some(reason) = reason {
                item.protected_reason = Some(reason.into());
                item.size.reclaimable_bytes = 0;
                if !reason.starts_with("未验证") {
                    item.risk = RiskLevel::Protected;
                }
            } else {
                item.reversibility = Reversibility::Quarantine;
            }
            if matches!(scope, Scope::Temp | Scope::SystemTemp) && !item.can_plan() {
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

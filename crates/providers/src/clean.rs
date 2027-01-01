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

fn known_roots(
    folder: impl Fn(&str) -> std::io::Result<std::path::PathBuf>,
) -> Vec<(Scope, String)> {
    use Scope::*;
    let mut roots = vec![];
    for (name, children) in [
        ("Temp", &[(Temp, "")][..]),
        ("Windows", &[(SystemTemp, "Temp")]),
        ("Profile", &[(Bun, r".bun\install\cache")]),
        ("Downloads", &[(Downloads, "")]),
        ("Recent", &[(Recent, "")]),
        (
            "LocalAppData",
            &[
                (Temp, "Temp"),
                (Local, r"Google\Chrome\User Data"),
                (Local, r"Microsoft\Edge\User Data"),
                (Local, r"Mozilla\Firefox\Profiles"),
                (Local, r"Netease\CloudMusic"),
                (Local, "DingTalk"),
                (Local, "Orca"),
                (Local, "Notion"),
                (Pip, r"pip\Cache"),
                (Uv, r"uv\cache"),
                (Npm, r"npm-cache\_cacache"),
                (Home, "ms-playwright"),
            ],
        ),
        (
            "RoamingAppData",
            &[
                (Roaming, "Code"),
                (Roaming, "Notion"),
                (Roaming, "Orca"),
                (Roaming, "DingTalk"),
                (Roaming, r"Netease\CloudMusic"),
            ],
        ),
    ] {
        let Ok(base) = folder(name) else { continue };
        for &(scope, child) in children {
            if let Ok(path) = base.join(child).into_os_string().into_string() {
                roots.push((scope, path));
            }
        }
    }
    roots
}

pub fn scan(
    generation: ScanGeneration,
    fs: &dyn VirtualFs,
    folder: impl Fn(&str) -> std::io::Result<std::path::PathBuf>,
) -> CleanScanSnapshot {
    use Scope::*;
    let mut roots = known_roots(folder);
    for (var, suffix, scope) in [
        ("TEMP", "", Temp),
        ("TMP", "", Temp),
        ("PIP_CACHE_DIR", "", Pip),
        ("UV_CACHE_DIR", "", Uv),
        ("npm_config_cache", r"\_cacache", Npm),
        ("BUN_INSTALL_CACHE_DIR", "", Bun),
        ("PLAYWRIGHT_BROWSERS_PATH", "", Home),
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
    // With no explicit policy, only report temporary fragments older than a week.
    let cutoff = match env::var("KLENO_EXPIRED_BEFORE_MS") {
        Err(env::VarError::NotPresent) => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| d.checked_sub(std::time::Duration::from_secs(7 * 86400)))
            .and_then(|d| d.as_millis().try_into().ok()),
        value => value.ok().and_then(|s| s.parse().ok()).filter(|&v| {
            UNIX_EPOCH
                .checked_add(std::time::Duration::from_millis(v))
                .is_some_and(|t| t < SystemTime::now())
        }),
    };
    scan_with(generation, fs, &roots, cutoff, |path| {
        let modified_ms = cutoff
            .filter(|_| {
                path.rsplit_once('.').is_some_and(|(_, ext)| {
                    matches!(
                        ext.to_ascii_lowercase().as_str(),
                        "tmp" | "temp" | "msi" | "exe"
                    )
                })
            })
            .and_then(|_| {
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
            let facts = evidence(&path);
            let project = key
                .match_indices('\\')
                .any(|(i, _)| blocked.contains(&key[..i]));
            let expired = matches!((facts.modified_ms,cutoff_ms),(Some(m),Some(c)) if m<c);
            let reason = if facts.active
                || rules::sensitive(&key)
                || (project && *scope != Scope::Project)
                || key
                    .match_indices('\\')
                    .any(|(i, _)| sentinels.contains(&key[..i]))
                || (key.split('\\').any(|part| part == "orca")
                    && !matches!(scope, Scope::Local | Scope::Roaming))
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
                item.evidence.push(format!(
                    "修改时间 {m} ms，过期界限 {}",
                    cutoff_ms.unwrap_or_default()
                ));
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

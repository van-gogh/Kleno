// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;

fn data_dirs(
    reg: &dyn VirtualRegistry,
    fs: &dyn VirtualFs,
    roots: &Folders,
) -> std::collections::BTreeSet<String> {
    let dirs = reg.values("@appdata").unwrap_or_default();
    if !dirs.is_empty() {
        return dirs
            .into_iter()
            .filter_map(|(_, v)| (!v.is_empty()).then_some(v))
            .collect();
    }
    let mut dirs = std::collections::BTreeSet::new();
    for name in ["LocalAppData", "RoamingAppData"] {
        if let Some(base) = roots.get(name) {
            for path in fs.list(base).unwrap_or_default() {
                if let Some(rel) = path.strip_prefix(base)
                    && let Some((dir, _)) = rel.trim_start_matches('\\').split_once('\\')
                {
                    dirs.insert(format!(r"{base}\{dir}"));
                }
            }
        }
    }
    dirs
}

fn inspectable(path: &str, roots: &Folders) -> bool {
    let Some((_, leaf)) = path.rsplit_once('\\') else {
        return false;
    };
    !matches!(
        leaf,
        "temp"
            | "programs"
            | "packages"
            | "microsoft"
            | "windows"
            | "common files"
            | "windowsapps"
            | "shared"
            | "data"
            | "cache"
    ) && path
        .get(2..)
        .is_some_and(|v| !v.contains([':', '*', '?', '"', '<', '>', '|', '\0']))
        && !path.starts_with('\\')
        && path
            .split('\\')
            .all(|s| !s.is_empty() && !s.ends_with(['.', ' ']))
        && [
            "ProgramFiles",
            "ProgramFilesX86",
            "LocalAppData",
            "RoamingAppData",
        ]
        .iter()
        .filter_map(|k| roots.get(*k))
        .map(|s| norm(s))
        .any(|r| path != r && below(path, &r))
}

fn inspect(path: &str, fs: &dyn VirtualFs, e: &mut Entry) -> Option<SizeMetrics> {
    let files = fs.list(path).ok()?;
    let mut size = match fs.metrics(path) {
        Ok(m) => m,
        Err(_) if files.is_empty() => return None,
        Err(_) => SizeMetrics::default(),
    };
    let mut bytes = 0u64;
    let mut complete = true;
    for file in files {
        let lower = norm(&file);
        if lower.ends_with(".vhdx") || lower.ends_with(".sys") || lower.contains(r"\lxss\") {
            if !lower.ends_with(".sys") {
                e.app.wsl = WslClassification::DistroData;
            }
            e.app.protected_reason = Some("包含虚拟磁盘、发行版数据或驱动，禁止清理".into());
        }
        if let Ok(m) = fs.metrics(&file) {
            bytes = bytes.saturating_add(m.logical_bytes);
            size.is_cloud_placeholder |= m.is_cloud_placeholder;
            size.is_reparse_point |= m.is_reparse_point;
        } else {
            complete = false;
        }
    }
    size.logical_bytes = size.logical_bytes.max(bytes);
    complete.then_some(size)
}

pub(super) fn evaluate(
    entries: &mut [Entry],
    roots: &Folders,
    fs: &dyn VirtualFs,
    reg: &dyn VirtualRegistry,
    generation: ScanGeneration,
) -> Vec<UninstallLeftover> {
    let dirs = data_dirs(reg, fs, roots);
    let mut names = HashMap::new();
    for entry in entries.iter() {
        *names.entry(norm(&entry.app.name)).or_insert(0usize) += 1;
    }
    let mut result = vec![];
    let locations: Vec<_> = entries
        .iter()
        .map(|e| e.app.install_location.as_deref().map(norm))
        .collect();
    for (i, e) in entries.iter_mut().enumerate() {
        e.app.id = CandidateId(format!("app:{}:{i}", generation.0));
        let name = norm(&e.app.name);
        let registered = matches!(
            e.app.source,
            AppInstallSource::Msi | AppInstallSource::Win32Registry
        );
        let normal = registered && matches!(e.status.as_str(), "verified" | "msi");
        let mut paths = vec![];
        if let Some(dir) = &e.app.install_location {
            paths.push(
                dir.trim()
                    .trim_matches('"')
                    .trim_end_matches('\\')
                    .to_owned(),
            );
        }
        if registered && name.chars().count() >= 3 {
            for dir in &dirs {
                let lower = norm(dir);
                if lower
                    .rsplit('\\')
                    .next()
                    .is_some_and(|leaf| leaf.contains(&name))
                    && !paths.iter().any(|p| norm(p) == lower)
                {
                    paths.push(dir.clone());
                }
            }
        }
        if normal {
            paths.insert(0, String::new());
        }
        if paths.is_empty() {
            paths.push(String::new());
        }
        let mut scored = vec![];
        for path in paths {
            let lower = norm(&path);
            let allowed = inspectable(&lower, roots);
            let exclusive = allowed
                && names[&name] == 1
                && lower.rsplit('\\').next() == Some(&name)
                && !locations.iter().enumerate().any(|(j, d)| {
                    i != j
                        && d.as_ref()
                            .is_some_and(|d| below(d, &lower) || below(&lower, d))
                });
            let metrics = if allowed && e.app.protected_reason.is_none() {
                inspect(&path, fs, e)
            } else {
                None
            };
            if lower.contains(".vhdx") || lower.contains(r"\lxss\") {
                e.app.protected_reason = Some("虚拟磁盘或发行版数据，禁止清理".into());
                e.app.wsl = WslClassification::DistroData;
            }
            let mut evidence = vec![];
            if registered {
                evidence.push("有安装登记".into());
            }
            if exclusive {
                evidence.push("专属目录与产品名完全一致".into());
            }
            let identity = if !e.code.is_empty() {
                evidence.push(format!("产品码 {}", e.code));
                true
            } else if let Some(p) = e.app.publisher.as_deref().filter(|s| !s.trim().is_empty()) {
                evidence.push(format!("发布商 {p}"));
                true
            } else {
                false
            };
            let strong = registered
                && exclusive
                && identity
                && metrics
                    .as_ref()
                    .is_some_and(|m| !m.is_cloud_placeholder && !m.is_reparse_point);
            let size = metrics.unwrap_or_default();
            if e.app.size.logical_bytes == 0 && locations[i].as_deref() == Some(&lower) {
                e.app.size.logical_bytes = size.logical_bytes;
            }
            evidence.push(
                if strong {
                    "高置信，多项证据一致"
                } else {
                    "低置信，仅作线索"
                }
                .into(),
            );
            scored.push((path, size, evidence, strong));
        }
        for (j, (path, size, mut evidence, strong)) in scored.into_iter().enumerate() {
            let app = &e.app;
            let mut c = CandidateItem::new(
                CandidateId(format!("{}:{j}", app.id.0)),
                ModuleKind::Uninstall,
                app.name.clone(),
            );
            c.display_path = path;
            c.size = size;
            c.requires_admin = app.requires_admin;
            c.rule_version = "uninstall-1".into();
            c.protected_reason = app.protected_reason.clone();
            if c.protected_reason.is_none() {
                c.risk = RiskLevel::Low;
                match e.status.as_str() {
                    "missing" if strong => {
                        c.risk = RiskLevel::High;
                        c.reversibility = Reversibility::Quarantine;
                        evidence.push("原卸载器缺失，仅允许高风险隔离".into());
                    }
                    "verified" | "msi" if normal && j == 0 => {
                        evidence.clear();
                        c.display_name = format!("交互卸载 {}", app.name);
                        c.display_path = app.install_location.clone().unwrap_or_default();
                        evidence.push(if e.status == "msi" {
                            "MSI 产品码已识别".into()
                        } else {
                            format!("本地卸载文件已验证 {}", e.exe)
                        });
                        c.risk = RiskLevel::Medium;
                        c.reversibility = Reversibility::InteractiveUninstaller;
                    }
                    _ => {}
                }
            }
            c.evidence = evidence;
            result.push(UninstallLeftover {
                app_id: app.id.clone(),
                candidate: c,
            });
        }
    }
    result
}

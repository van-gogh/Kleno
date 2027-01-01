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

fn inspect(path: &str, fs: &dyn VirtualFs, e: &mut Entry) -> Vec<(String, SizeMetrics)> {
    let Ok(files) = fs.list(path) else {
        e.app
            .protected_reason
            .get_or_insert("目录内容无法核实".into());
        return vec![];
    };
    let mut result = vec![];
    let mut bytes = 0u64;
    for file in files {
        let lower = norm(&file);
        if !below(&lower, &norm(path)) || !crate::clean::rules::valid(lower.as_str()) {
            continue;
        }
        if is_wsl(&lower) || lower.ends_with(".sys") {
            if !lower.ends_with(".sys") {
                e.app.wsl = WslClassification::DistroData
            }
            e.app.protected_reason = Some("包含虚拟磁盘、发行版数据或驱动，禁止清理".into());
        }
        if file.ends_with('\\') {
            continue;
        }
        let Ok(mut m) = fs.metrics(&file) else {
            e.app
                .protected_reason
                .get_or_insert("无法完整核实安装目录".into());
            continue;
        };
        bytes = bytes.saturating_add(m.logical_bytes);
        m.reclaimable_bytes = 0;
        result.push((file, m));
    }
    if e.app.size.logical_bytes == 0
        && e.app
            .install_location
            .as_ref()
            .is_some_and(|r| norm(r) == norm(path))
    {
        e.app.size.logical_bytes = bytes;
    }
    result
}

const UNKNOWN: &str = "归属未确认，仅按名称或路径发现";
const CONFIRMED: &str = "归属确认到此应用";

fn action_reason(e: &Entry, guard: &Protection<'_>, roots: &Folders) -> Option<&'static str> {
    if e.app.requires_admin {
        return Some("需管理员，请在 Windows 已安装的应用处理");
    }
    if !e.user_msi
        || e.app.source != AppInstallSource::Msi
        || e.code.is_empty()
        || e.status != "msi"
        || e.sources.len() != 1
    {
        return Some(
            "未核实唯一当前用户 MSI 或缺少已审核的厂商模板，请在 Windows 已安装的应用处理",
        );
    }
    let dir = e
        .app
        .install_location
        .as_deref()
        .unwrap_or_default()
        .trim_end_matches('\\');
    if !["LocalAppData", "RoamingAppData"]
        .iter()
        .filter_map(|k| roots.get(*k))
        .any(|r| below(&norm(dir), &norm(r)))
        || !inspectable(&norm(dir), roots)
    {
        return Some("当前用户安装范围未核实");
    }
    if let Err(reason) = guard.check(dir, true) {
        return Some(reason);
    }
    if guard.policy.mode != WriteMode::FullWriteUser
        || !guard
            .policy
            .allowed_actions
            .contains(&ActionKind::UninstallInteractive)
    {
        return Some("当前模式或版本不支持交互卸载，请在 Windows 已安装的应用处理");
    }
    None
}

pub(super) fn evaluate(
    entries: &mut [Entry],
    roots: &Folders,
    input: &ScanFs<'_>,
    guard: &Protection<'_>,
    generation: ScanGeneration,
) -> (Vec<UninstallLeftover>, HashMap<CandidateId, FileProof>) {
    let mut residuals = HashMap::new();
    let dirs = data_dirs(input.registry, input.fs, roots);
    let mut result = vec![];
    for (i, e) in entries.iter_mut().enumerate() {
        let name = norm(&e.app.name);
        let mut paths = Vec::new();
        if let Some(dir) = e.app.install_location.as_deref() {
            paths.push(dir.trim_end_matches('\\').to_owned())
        }
        if !e.sources.is_empty() && name.chars().count() >= 3 {
            for dir in &dirs {
                if norm(dir)
                    .rsplit('\\')
                    .next()
                    .is_some_and(|leaf| leaf.contains(&name))
                    && !paths.iter().any(|p| norm(p) == norm(dir))
                {
                    paths.push(dir.clone())
                }
            }
        }
        let mut files = vec![];
        if e.app.wsl == WslClassification::None && !guard.wsl.incomplete {
            for path in paths {
                if inspectable(&norm(&path), roots) && !guard.wsl.associated(&path) {
                    let installed = e
                        .app
                        .install_location
                        .as_ref()
                        .is_some_and(|root| norm(root) == norm(&path));
                    let observed = inspect(&path, input.fs, e);
                    // Installed program files do not become leftovers just because they were listed.
                    if !installed || e.status == "missing" {
                        files.extend(observed);
                    }
                }
            }
        }
        if e.app.protected_reason.is_none() {
            e.app.protected_reason = action_reason(e, guard, roots).map(str::to_owned)
        }
        let app = &mut e.app;
        app.id = CandidateId(format!("app:{}:{i}", generation.0));
        let mut c = CandidateItem::new(
            app.id.clone(),
            ModuleKind::Uninstall,
            format!("交互卸载 {}", app.name),
        );
        c.rule_version = "uninstall/v1".into();
        c.display_path = app.install_location.clone().unwrap_or_default();
        c.requires_admin = app.requires_admin;
        c.protected_reason = app.protected_reason.clone();
        c.evidence = vec![
            format!(
                "识别依据：{:?}，合并前 {} 条登记",
                app.source,
                e.sources.len()
            ),
            if app.requires_admin {
                "机器范围".into()
            } else if e.user_msi {
                "当前用户非托管 MSI".into()
            } else {
                "当前用户归属未核实".into()
            },
            "卸载本身不能通过隔离仓撤销".into(),
        ];
        if let Some(reason) = &c.protected_reason {
            c.evidence.push(format!("限制原因：{reason}"));
            c.evidence
                .push("可做的事：在 Windows 已安装的应用中核对".into());
        } else {
            c.risk = RiskLevel::Medium;
            c.reversibility = Reversibility::InteractiveUninstaller
        }
        result.push(UninstallLeftover {
            app_id: app.id.clone(),
            candidate: c,
        });
        for (j, (path, size)) in files.into_iter().enumerate() {
            let mut c = CandidateItem::new(
                CandidateId(format!("residual:{}:{i}:{j}", generation.0)),
                ModuleKind::Uninstall,
                app.name.clone(),
            );
            c.rule_version = "uninstall/v1/residual-file".into();
            let reason = guard.reason(&path);
            if reason.is_none()
                && !app.requires_admin
                && !size.is_cloud_placeholder
                && !size.is_reparse_point
                && let Ok(p) = guard.check(&path, false)
                && p.logical_bytes == size.logical_bytes
                && p.link_count == 1
            {
                residuals.insert(c.id.clone(), p);
            }
            c.display_path = path;
            c.size = size;
            c.requires_admin = app.requires_admin;
            c.protected_reason = Some(reason.unwrap_or(UNKNOWN).into());
            c.evidence = vec![
                UNKNOWN.into(),
                "限制原因：缺少卸载前文件身份和排他归属证据".into(),
                "可做的事：仅查看，不能隔离目录或同名文件".into(),
            ];
            result.push(UninstallLeftover {
                app_id: app.id.clone(),
                candidate: c,
            });
        }
    }
    (result, residuals)
}

/// A subsequent scan can establish ownership only with a trusted pre-uninstall
/// inventory and a fresh, exclusive file match. Ownership alone never enables removal.
pub fn confirm_owner(
    item: &mut UninstallLeftover,
    app_id: &CandidateId,
    prior: &FileProof,
    catalog: &HashMap<CandidateId, FileProof>,
    exclusive: bool,
) -> bool {
    let c = &mut item.candidate;
    let Some(current) = catalog.get(&c.id) else {
        return false;
    };
    if item.app_id != *app_id
        || c.rule_version != "uninstall/v1/residual-file"
        || !exclusive
        || prior != current
        || current.file_id == [0; 16]
        || current.volume_guid.is_empty()
        || current.volume_serial == 0
        || current.link_count != 1
        || current.attributes & (0x10 | 0x400 | 0x1000 | 0x40000 | 0x400000) != 0
        || current.logical_bytes != c.size.logical_bytes
        || c.protected_reason.as_deref() != Some(UNKNOWN)
    {
        return false;
    }
    c.evidence = vec![
        CONFIRMED.into(),
        "限制原因：尚需确认文件可再生并通过保护复验".into(),
        "可做的事：仅查看".into(),
    ];
    c.protected_reason = Some("可再生性未确认，仅供查看".into());
    true
}

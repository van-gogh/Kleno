// SPDX-License-Identifier: GPL-3.0-or-later
use crate::clean::{
    ScanFs,
    protection::{Protection, below, default_policy, unavailable},
};
use kleno_domain::*;
use std::collections::HashMap;

pub(crate) mod check;
mod history;
pub use history::Disabled;
#[cfg(test)]
mod tests;

pub fn controllable(item: &StartupItem) -> bool {
    readonly_reason(item).is_none()
}
pub fn readonly_reason(item: &StartupItem) -> Option<&str> {
    item.protected_reason.as_deref().or_else(|| {
        (!item.can_toggle
            || item.requires_admin
            || matches!(
                item.source,
                StartupSource::StoreTask | StartupSource::HklmRun
            ))
        .then_some("尚未通过启动控制验证，仅供查看")
    })
}

#[derive(Default)]
pub struct StartupReport {
    pub snapshot: StartupScanSnapshot,
    pub bindings: HashMap<CandidateId, Binding>,
}

pub struct Binding {
    /// Exact Run value name, link path, or task path. Never use a display field for lookup.
    pub key: String,
    pub target: FileProof,
    pub link: Option<FileProof>,
}

mod rows;
use rows::{Row, rows};
fn binding(
    row: &Row,
    guard: &Protection<'_>,
    roots: &HashMap<String, String>,
) -> Result<Binding, &'static str> {
    if guard.wsl.associated(&row.name) || guard.wsl.associated(&row.command) {
        return Err("WSL 组件、命令或发行版");
    }
    if let Some(reason) = row.locked.or_else(|| {
        check::reason(
            &row.name,
            &row.command,
            roots.get("Windows").map_or("", String::as_str),
        )
    }) {
        return Err(reason);
    }
    let path = check::target(&row.command, row.source, roots)?;
    let target = guard.check(&path, false)?;
    if target.link_count != 1 || target.attributes & 6 != 0 {
        return Err("目标为链接、隐藏或系统文件");
    }
    let link = if row.source == StartupSource::StartupFolder {
        let p = guard.check(&row.key, false)?;
        if p.link_count != 1 || p.attributes & 7 != 0 {
            return Err("快捷方式有多个链接或属性受限");
        }
        Some(p)
    } else {
        None
    };
    Ok(Binding {
        key: row.key.clone(),
        target,
        link,
    })
}

fn action(source: StartupSource) -> ActionKind {
    match source {
        StartupSource::ScheduledTask => ActionKind::StartupTaskToggle,
        StartupSource::StartupFolder => ActionKind::StartupLinkToggle,
        _ => ActionKind::StartupRunToggle,
    }
}

fn permitted(source: StartupSource, p: &PolicySnapshot) -> bool {
    p.mode == WriteMode::FullWriteUser && p.allowed_actions.contains(&action(source))
}

pub fn scan(
    generation: ScanGeneration,
    fs: &dyn VirtualFs,
    registry: &dyn VirtualRegistry,
) -> StartupScanSnapshot {
    scan_catalog(
        generation,
        &ScanFs {
            fs,
            registry,
            proof: &unavailable,
        },
        &default_policy(),
        &[],
    )
    .snapshot
}

pub fn scan_catalog(
    generation: ScanGeneration,
    input: &ScanFs<'_>,
    policy: &PolicySnapshot,
    history: &[Disabled],
) -> StartupReport {
    let roots = input
        .registry
        .values("@folders")
        .unwrap_or_default()
        .into_iter()
        .collect();
    let guard = Protection::new(input, policy);
    let mut report = StartupReport::default();
    let out = &mut report.snapshot;
    out.generation = generation;
    let mut seen = HashMap::new();
    let mut sources = Vec::new();
    for row in rows(input, &roots) {
        let id = CandidateId(format!("startup:{}:{}", generation.0, out.items.len()));
        let result = binding(&row, &guard, &roots);
        sources.push((row.source, row.key, row.command.clone()));
        let locked = result
            .as_ref()
            .err()
            .copied()
            .or_else(|| (!permitted(row.source, policy)).then_some("当前模式或版本仅供查看"));
        let item = StartupItem {
            id: id.clone(),
            source: row.source,
            name: row.name,
            control_state: row.state,
            enabled: matches!(
                row.state,
                StartupControlState::Configured | StartupControlState::TaskEnabled
            ),
            backup_id: None,
            can_toggle: locked.is_none(),
            publisher: None,
            display_command: row.command,
            requires_admin: row.admin,
            protected_reason: locked.map(str::to_owned),
        };
        let mut suggest = |title: &str, description: &str, evidence, target_ids| {
            out.suggestions.push(OptimizeSuggestion {
                id: CandidateId(format!("opt:{}", id.0)),
                title: title.into(),
                description: description.into(),
                risk: RiskLevel::Low,
                evidence,
                target_ids,
            });
        };
        if row.missing
            && !guard.wsl.incomplete
            && !guard.wsl.associated(&item.display_command)
            && !guard.wsl.associated(&item.name)
        {
            suggest(
                "孤立启动快捷方式",
                "本地目标已不存在，确认软件状态后再处理。",
                vec![item.name.clone()],
                vec![id.clone()],
            );
        }
        if let Ok(binding) = result {
            let key = (
                binding.target.volume_guid.to_lowercase(),
                binding.target.volume_serial,
                binding.target.file_id,
            );
            if let Some((other, first)) = seen.insert(key, (item.name.clone(), id.clone())) {
                suggest(
                    "重复的第三方自启",
                    "两项配置指向同一程序，实际登录行为请在系统设置中确认。",
                    vec![other, item.name.clone()],
                    vec![first, id.clone()],
                );
            }
            report.bindings.insert(id, binding);
        }
        out.items.push(item);
    }
    history::join(out, &guard, history, &roots, &sources);
    out.suggestions.push(OptimizeSuggestion {
        id: CandidateId(format!("dns:{}", generation.0)),
        target_ids: vec![],
        title: "按需刷新 DNS 缓存".into(),
        description: "仅在域名解析异常或地址变更后考虑刷新，本次扫描不会执行。".into(),
        risk: RiskLevel::Low,
        evidence: vec!["通用排查提示，未检测网络故障".into()],
    });
    report
}

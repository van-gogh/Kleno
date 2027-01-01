// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::*;
use std::collections::HashMap;

#[cfg(test)]
mod tests;

pub fn controllable(item: &StartupItem) -> bool {
    readonly_reason(item).is_none()
}

pub fn readonly_reason(item: &StartupItem) -> Option<&str> {
    item.protected_reason.as_deref().or(match item.source {
        StartupSource::ScheduledTask => Some("计划任务仅供查看"),
        StartupSource::StoreTask => Some("Store 启动项由系统管理"),
        _ => None,
    })
}

fn reason(name: &str, command: &str, windows: &str) -> Option<&'static str> {
    let s = format!("{name} {command}")
        .replace('/', "\\")
        .to_lowercase();
    if [
        "defender",
        "antivirus",
        "security",
        "安全",
        "杀毒",
        "火绒",
        "360",
        "huorong",
        "avast",
        "kaspersky",
        "eset",
        "mcafee",
        "sophos",
        "crowdstrike",
        "sentinelone",
        "malwarebytes",
        "bitdefender",
        "norton",
        "antimalware",
        "msmpeng",
        "windefend",
        "hids",
        "edr",
    ]
    .iter()
    .any(|v| s.contains(v))
    {
        Some("安全软件，禁止停用")
    } else if s.contains(r"\windowsapps\") || s.contains("shell:appsfolder") {
        Some("Store 启动项由系统管理")
    } else if s.contains(r"\microsoft\")
        || s.contains(r"\system32\")
        || s.contains(r"\syswow64\")
        || s.contains("%systemroot%")
        || s.contains("%windir%")
        || (!windows.is_empty() && s.contains(&format!(r"{}\", windows.to_lowercase())))
    {
        Some("系统组件或系统任务")
    } else if command.trim().is_empty() {
        Some("无法确认启动目标")
    } else {
        None
    }
}

pub fn scan(
    generation: ScanGeneration,
    fs: &dyn VirtualFs,
    registry: &dyn VirtualRegistry,
) -> StartupScanSnapshot {
    use StartupSource::*;
    let roots: HashMap<_, _> = registry
        .values("@folders")
        .unwrap_or_default()
        .into_iter()
        .collect();
    let windows = roots.get("Windows").map(String::as_str).unwrap_or_default();
    let mut out = StartupScanSnapshot {
        generation,
        ..Default::default()
    };
    let mut seen = HashMap::<String, (String, CandidateId)>::new();
    let mut add = |name: String,
                   source,
                   command: String,
                   admin,
                   enabled,
                   locked: Option<&str>,
                   missing: bool| {
        let item = StartupItem {
            control_state: match source {
                ScheduledTask if enabled => StartupControlState::TaskEnabled,
                ScheduledTask => StartupControlState::TaskDisabled,
                StoreTask => StartupControlState::Unknown,
                _ => StartupControlState::Configured,
            },
            backup_id: None,
            can_toggle: false,
            id: CandidateId(format!("startup:{}:{}", generation.0, out.items.len())),
            protected_reason: locked
                .or_else(|| reason(&name, &command, windows))
                .map(str::to_owned),
            name,
            source,
            display_command: command,
            requires_admin: admin,
            enabled,
            publisher: None,
        };
        let mut suggest = |title: &str, desc: &str, evidence, target_ids| {
            out.suggestions.push(OptimizeSuggestion {
                target_ids,
                id: CandidateId(format!("opt:{}", item.id.0)),
                title: title.into(),
                description: desc.into(),
                risk: RiskLevel::Low,
                evidence,
            })
        };
        if missing {
            suggest(
                "孤立启动快捷方式",
                "本地目标已不存在，确认软件已卸载后再处理。",
                vec![item.name.clone(), item.display_command.clone()],
                vec![item.id.clone()],
            );
        } else if enabled && controllable(&item) {
            let key = item.display_command.trim().to_lowercase();
            if let Some((other, id)) = seen.insert(key, (item.name.clone(), item.id.clone())) {
                suggest(
                    "重复的第三方自启",
                    "两项启动命令相同，确认后可保留一项。",
                    vec![other, item.name.clone()],
                    vec![id, item.id.clone()],
                );
            }
        }
        out.items.push(item);
    };
    for (hive, source) in [("HKCU", HkcuRun), ("HKLM", HklmRun), ("HKLM32", HklmRun)] {
        let base = format!(r"{hive}\SOFTWARE\Microsoft\Windows\CurrentVersion");
        for (suffix, locked) in [
            ("Run", None),
            ("RunOnce", Some("一次性启动项")),
            (r"Policies\Explorer\Run", Some("由组策略管理")),
        ] {
            let key = format!(r"{base}\{suffix}");
            for (name, command) in registry.values(&key).unwrap_or_default() {
                add(
                    name,
                    source,
                    command,
                    source == HklmRun,
                    true,
                    locked,
                    false,
                );
            }
        }
    }
    for (key, admin) in [("Startup", false), ("CommonStartup", true)] {
        let Some(root) = roots.get(key) else { continue };
        for path in fs.list(root).unwrap_or_default() {
            let Some((parent, name)) = path.rsplit_once('\\') else {
                continue;
            };
            if !parent.eq_ignore_ascii_case(root.trim_end_matches('\\'))
                || !name.to_lowercase().ends_with(".lnk")
            {
                continue;
            }
            let (state, target) = registry
                .values(&format!("@link:{path}"))
                .unwrap_or_default()
                .pop()
                .unwrap_or_default();
            let locked = match state.as_str() {
                "present" => None,
                "missing" => Some("快捷方式目标不存在"),
                _ => Some("快捷方式目标未验证"),
            };
            add(
                name.into(),
                StartupFolder,
                if target.is_empty() { path } else { target },
                admin,
                true,
                locked,
                state == "missing",
            );
        }
    }
    for (name, data) in registry.values("@tasks").unwrap_or_default() {
        let Some((state, command)) = data.split_once('\t') else {
            continue;
        };
        let Ok(enabled) = state.parse() else { continue };
        let locked = reason(&name, command, windows).or(Some("计划任务仅供查看"));
        add(
            name,
            ScheduledTask,
            command.into(),
            true,
            enabled,
            locked,
            false,
        );
    }
    for (package, name) in registry.values("@store-startup").unwrap_or_default() {
        add(
            name,
            StoreTask,
            package,
            false,
            false,
            Some("Store 声明项，实际状态请在系统设置中确认"),
            false,
        );
    }
    out.suggestions.push(OptimizeSuggestion {
        id: CandidateId(format!("dns:{}", generation.0)),
        target_ids: vec![],
        title: "按需刷新 DNS 缓存".into(),
        description: "仅在域名解析异常或地址变更后考虑刷新，本次扫描不会执行。".into(),
        risk: RiskLevel::Low,
        evidence: vec!["通用排查提示，未检测网络故障".into()],
    });
    out
}

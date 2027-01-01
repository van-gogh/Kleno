// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
pub(super) struct Row {
    pub name: String,
    pub key: String,
    pub source: StartupSource,
    pub command: String,
    pub state: StartupControlState,
    pub admin: bool,
    pub locked: Option<&'static str>,
    pub missing: bool,
}

pub(super) fn rows(input: &ScanFs<'_>, roots: &HashMap<String, String>) -> Vec<Row> {
    use StartupControlState::*;
    use StartupSource::*;
    let reg = input.registry;
    let mut result = vec![];
    let raw: HashMap<_, _> = reg
        .values("@run-proofs")
        .unwrap_or_default()
        .into_iter()
        .collect();
    for (hive, source) in [("HKCU", HkcuRun), ("HKLM", HklmRun), ("HKLM32", HklmRun)] {
        let base = format!(r"{hive}\SOFTWARE\Microsoft\Windows\CurrentVersion");
        for (suffix, locked) in [
            ("Run", None),
            ("RunOnce", Some("一次性启动项")),
            (r"Policies\Explorer\Run", Some("由组策略管理")),
        ] {
            for (name, command) in reg.values(&format!(r"{base}\{suffix}")).unwrap_or_default() {
                let admin = source == HklmRun;
                let locked = locked.or(if admin {
                    Some("机器级启动项，需管理员权限")
                } else if name.trim().is_empty() || raw.get(&name) != Some(&command) {
                    Some("Run 原始类型、字节或用户身份未核实")
                } else {
                    None
                });
                result.push(Row {
                    key: name.clone(),
                    name,
                    source,
                    command,
                    state: Configured,
                    admin,
                    locked,
                    missing: false,
                });
            }
        }
    }
    for (key, admin) in [("Startup", false), ("CommonStartup", true)] {
        let Some(root) = roots.get(key) else { continue };
        for path in input.fs.list(root).unwrap_or_default() {
            let Some((parent, name)) = path.rsplit_once('\\') else {
                continue;
            };
            if !parent.eq_ignore_ascii_case(root.trim_end_matches('\\'))
                || !name.to_lowercase().ends_with(".lnk")
            {
                continue;
            }
            let (status, command) = reg
                .values(&format!("@link:{path}"))
                .ok()
                .and_then(|mut v| v.pop())
                .unwrap_or_default();
            let missing = status == "missing";
            let locked = match status.as_str() {
                _ if admin => Some("公共启动文件夹，需管理员权限"),
                "present" => None,
                "missing" => Some("快捷方式目标不存在"),
                _ => Some("快捷方式、参数或工作目录未验证"),
            };
            result.push(Row {
                name: name.into(),
                key: path,
                source: StartupFolder,
                command,
                state: Configured,
                admin,
                locked,
                missing,
            });
        }
    }
    let tasks = reg.values("@startup-tasks").unwrap_or_default();
    let detailed = !tasks.is_empty();
    let tasks = if detailed {
        tasks
    } else {
        reg.values("@tasks").unwrap_or_default()
    };
    for (name, data) in tasks {
        let mut parts = data.splitn(if detailed { 3 } else { 2 }, '\t');
        let state = match parts.next() {
            Some("true") => TaskEnabled,
            Some("false") => TaskDisabled,
            _ => Unknown,
        };
        let user = detailed && parts.next() == Some("true");
        let command = parts.next().unwrap_or_default().to_owned();
        let locked = if !user {
            Some("未确认当前用户低权限、单登录触发器、单动作与任务权限")
        } else if state != TaskEnabled {
            Some("任务未启用，需核验本工具的停用备份")
        } else {
            None
        };
        result.push(Row {
            key: name.clone(),
            name,
            source: ScheduledTask,
            command,
            state,
            admin: !user,
            locked,
            missing: false,
        });
    }
    for (command, name) in reg.values("@store-startup").unwrap_or_default() {
        result.push(Row {
            key: name.clone(),
            name,
            source: StoreTask,
            command,
            state: Unknown,
            admin: false,
            locked: Some("Store 声明项，实际状态请在系统设置中确认"),
            missing: false,
        });
    }
    result
}

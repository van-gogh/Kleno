// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::clean::{rules, wsl};

pub(crate) fn reason(name: &str, command: &str, windows: &str) -> Option<&'static str> {
    let s = format!("{name} {command}")
        .replace('/', "\\")
        .to_lowercase();
    if security(&s) {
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

pub(super) fn target(
    command: &str,
    source: StartupSource,
    folders: &HashMap<String, String>,
) -> Result<String, &'static str> {
    let raw = command.trim();
    let path = if let Some(rest) = raw.strip_prefix('"') {
        rest.strip_suffix('"').ok_or("无法唯一解析命令或参数")?
    } else if source == StartupSource::HkcuRun && raw.contains(char::is_whitespace) {
        return Err("未加引号的命令或存在启动参数");
    } else {
        raw
    };
    let lower = path.to_lowercase();
    if wsl::is_wsl(&lower) {
        return Err("WSL 组件、命令或网络目标");
    }
    if !rules::valid(path)
        || path.contains(['%', '\r', '\n', '\t', '&', '|', ';', '^'])
        || !lower.ends_with(".exe")
        || matches!(
            lower.rsplit('\\').next(),
            Some(
                "cmd.exe"
                    | "powershell.exe"
                    | "pwsh.exe"
                    | "rundll32.exe"
                    | "regsvr32.exe"
                    | "mshta.exe"
                    | "wscript.exe"
                    | "cscript.exe"
                    | "msiexec.exe"
                    | "explorer.exe"
                    | "python.exe"
                    | "node.exe"
            )
        )
        || !["LocalAppData", "RoamingAppData"]
            .iter()
            .filter_map(|k| folders.get(*k))
            .any(|r| below(path, r))
        || [
            "Windows",
            "ProgramData",
            "ProgramFiles",
            "ProgramFilesX86",
            "CommonStartup",
            "Startup",
        ]
        .iter()
        .filter_map(|k| folders.get(*k))
        .any(|r| below(path, r))
        || lower
            .split('\\')
            .any(|p| matches!(p, "temp" | "packages" | "cache" | "downloads"))
    {
        return Err("无法确认唯一的当前用户本地应用");
    }
    Ok(path.into())
}

pub(crate) fn security(s: &str) -> bool {
    [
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
}

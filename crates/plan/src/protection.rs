// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{CandidateItem, Confirmation, ModuleKind, ProtectionDecision, Reversibility};

pub(crate) fn canonical(item: &CandidateItem) -> String {
    item.display_path.replace('/', "\\").to_lowercase()
}
pub fn hard(path: &str) -> bool {
    if path.get(1..3) != Some(":\\") || !path.as_bytes()[0].is_ascii_alphabetic() {
        return true;
    }
    let rest = &path[3..];
    if matches!(
        rest,
        "windows" | "program files" | "program files (x86)" | "users" | "programdata"
    ) || rest.starts_with("windows\\")
        || rest.starts_with("programdata\\")
        || rest.starts_with("program files\\")
        || rest.starts_with("program files (x86)\\")
    {
        return true;
    }
    rest.split('\\').any(|p| {
        p.is_empty()
            || p.ends_with([' ', '.'])
            || p.contains([':', '\0', '*', '?', '~'])
            || matches!(
                p,
                "wsl"
                    | "wsl.exe"
                    | "lxss"
                    | "system32"
                    | "syswow64"
                    | "winsxs"
                    | "system volume information"
                    | "$recycle.bin"
                    | "boot"
                    | "recovery"
                    | "windowsapps"
                    | "programdata.old"
                    | ".git"
                    | ".svn"
                    | ".hg"
                    | ".gitignore"
                    | "cargo.toml"
                    | "package.json"
                    | "go.mod"
                    | "pyproject.toml"
                    | "agents.md"
                    | ".ssh"
                    | ".aws"
                    | ".gnupg"
                    | ".azure"
                    | ".env"
                    | "credentials"
                    | "secrets"
                    | "login data"
                    | "cookies"
                    | "sessions"
                    | "bookmarks"
                    | "backup"
                    | "backups"
                    | "quarantine"
                    | "kleno"
                    | "release"
                    | "releases"
                    | "signed"
                    | "workspaces"
                    | "source"
                    | "repos"
            )
            || p.split(['-', '_', '.', ' ']).any(|s| {
                matches!(
                    s,
                    "mes" | "bidsys" | "orca" | "codex" | "kleno" | "backup" | "signed"
                )
            })
            || [
                ".db", ".sqlite", ".sqlite3", "-wal", "-shm", "-journal", ".mdf", ".bak",
                ".backup", ".pfx", ".pem", ".key", ".vhdx", ".rs", ".ts", ".py", ".cs", ".cpp",
            ]
            .iter()
            .any(|s| p.ends_with(s))
    })
}

pub fn evaluate(item: &CandidateItem) -> ProtectionDecision {
    evaluate_for(item, None)
}

pub(crate) fn evaluate_for(
    item: &CandidateItem,
    confirmation: Option<Confirmation<'_>>,
) -> ProtectionDecision {
    use ModuleKind::*;
    use Reversibility::*;
    let path = canonical(item);
    let file = item.reversibility != RegistryBackup;
    let reason = if (file || item.rule_version == "startup/v1/link") && hard(&path) {
        Some("HardDeny")
    } else if !confirmation.map_or_else(|| item.can_plan(), |c| c.allows(item))
        || item.requires_admin
        || item.size.is_cloud_placeholder
        || item.size.is_reparse_point
        || (item.reversibility == Quarantine && item.size.hard_link_count != 1)
    {
        Some(
            item.protected_reason
                .as_deref()
                .unwrap_or("ProtectedContext"),
        )
    } else {
        let explicit = match (item.module, item.reversibility, item.rule_version.as_str()) {
            (Clean | Disk, Quarantine, rule) => match rule {
                "clean/v1/temp" => path.ends_with(".tmp") || path.ends_with(".temp"),
                "clean/v1/installer" => path.ends_with(".msi") || path.ends_with(".exe"),
                "clean/v1/privacy" => path.ends_with(".lnk"),
                "clean/v1/bytecode" => path.contains("\\__pycache__\\") && path.ends_with(".pyc"),
                "clean/v1/dependency" => {
                    path.contains("\\.venv\\") || path.contains("\\node_modules\\")
                }
                "clean/v1/build" => path.contains("\\target\\"),
                "clean/v1/browser" | "clean/v1/editor" | "clean/v1/app" => path
                    .split('\\')
                    .any(|p| matches!(p, "cache" | "cache2" | "code cache" | "gpucache")),
                _ => matches!(
                    rule.strip_prefix("clean/v1/"),
                    Some("packages" | "browser-runtime")
                ),
            },
            (Uninstall, Quarantine, "uninstall/v1/residual-file") => {
                item.risk == kleno_domain::RiskLevel::High
            }
            (Startup, RegistryBackup, "startup/v1/run" | "startup/v1/task") => true,
            (Startup, Quarantine | RegistryBackup, "startup/v1/link") => {
                path.ends_with(".lnk") && item.size.hard_link_count == 1
            }
            (Uninstall, InteractiveUninstaller, "uninstall/v1") => true,
            (Startup, RegistryBackup, "registry/v1") => {
                path == r"hkcu\software\microsoft\windows\currentversion\explorer\advanced"
            }
            _ => false,
        };
        (!explicit).then_some("UnknownDeny")
    };
    ProtectionDecision {
        allowed: reason.is_none(),
        reason: reason.map(String::from),
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
use super::{CandidateEvidence, Scope};
use kleno_domain::RiskLevel::{self, *};

pub(crate) fn valid(path: &str) -> bool {
    path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && path.get(1..3) == Some(":\\")
        && path[3..].split('\\').all(|s| {
            !s.is_empty()
                && !s.ends_with([' ', '.'])
                && !s.contains(['/', ':', '\0', '?', '*', '"', '<', '>', '|'])
        })
}

pub(crate) fn sensitive(path: &str) -> bool {
    path.split('\\').nth(1) == Some("windows")
        || path.split('\\').any(|part| {
            matches!(
                part,
                ".git"
                    | ".ssh"
                    | ".hg"
                    | ".svn"
                    | "programdata"
                    | "windowsapps"
                    | "program files"
                    | "program files (x86)"
                    | "$recycle.bin"
                    | "system volume information"
                    | "database"
                    | "databases"
                    | "mysql"
                    | "postgresql"
                    | "mongodb"
                    | "redis"
                    | "repo"
                    | "repos"
                    | "repository"
                    | "projects"
                    | "project"
                    | "repositories"
                    | "secrets"
                    | "keys"
                    | "vault"
                    | "备份"
                    | "数据库"
                    | ".aws"
                    | ".gnupg"
                    | ".codex"
                    | ".orca"
                    | "backup"
                    | "backups"
                    | "quarantine"
                    | "sessions"
                    | "cookies"
                    | "login data"
                    | "bookmarks"
                    | "local storage"
                    | "indexeddb"
                    | "attachments"
                    | "downloads-music"
                    | "chatfiles"
                    | "userdata"
                    | "system32"
                    | "winsxs"
                    | "installer"
                    | "config"
                    | "credentials"
                    | "kleno"
                    | "workspaces"
            ) || [
                "orca",
                "codex",
                "bidsys",
                "kleno",
                "id_rsa",
                "id_ed25519",
                "id_ecdsa",
                "id_dsa",
                ".env",
                "backup",
            ]
            .iter()
            .any(|s| part.contains(s))
                || part.split(['-', '_', '.', ' ']).any(|s| {
                    matches!(
                        s,
                        "mes"
                            | "bidsys"
                            | "codex"
                            | "backup"
                            | "signed"
                            | "orca"
                            | "kleno"
                            | "db"
                            | "sqlite"
                            | "sqlite3"
                            | "bak"
                            | "mdf"
                            | "ldf"
                            | "sql"
                            | "pem"
                            | "key"
                            | "pfx"
                            | "ppk"
                            | "kdbx"
                            | "id_rsa"
                            | "vhdx"
                    )
                })
                || [
                    ".db", ".sqlite", ".sqlite3", "-wal", "-shm", ".bak", ".vhdx", ".pem", ".key",
                    ".mp3", ".flac", ".ncm", ".pfx", ".rs", ".ts", ".py", ".js",
                ]
                .iter()
                .any(|s| part.ends_with(s))
        })
}

pub(super) struct Rule {
    pub id: &'static str,
    pub title: &'static str,
    pub risk: RiskLevel,
    pub detail: String,
}
impl Rule {
    pub fn reason(&self, f: &CandidateEvidence, expired: bool) -> Option<&'static str> {
        match self.id {
            "temp" if !expired => Some("未验证过期"),
            "installer" if !expired || !f.standalone_unsigned => Some("未验证独立、未签名和过期"),
            "privacy" if !f.verified_recent_project => Some("未验证最近项目快捷方式"),
            "dependency" | "build" | "browser-runtime" if !f.verified_rebuild => {
                Some("未验证可再生性")
            }
            "protected" => Some("保留下载、附件、会话与用户数据"),
            _ => None,
        }
    }
}

pub(super) fn classify(scope: Scope, root: &str, rel: &str) -> Option<Rule> {
    use Scope::*;
    let lower = root.to_lowercase();
    let parts: Vec<_> = rel.split('\\').collect();
    let name = *parts.last()?;
    let mut detail = String::new();
    let (id, title, risk) = match scope {
        Temp | SystemTemp
            if !lower.split('\\').chain(parts.iter().copied()).any(|s| {
                s.contains("orca")
                    || s.contains("project")
                    || s.contains("codex")
                    || s.contains("bidsys")
                    || s.contains("mes-")
                    || s.contains("mes_")
            }) && (name.ends_with(".tmp") || name.ends_with(".temp")) =>
        {
            ("temp", "过期临时碎片", Low)
        }
        Local | Roaming => {
            let app = lower.rsplit('\\').next()?;
            let cache = |s: &str| matches!(s, "cache" | "code cache" | "gpucache");
            let browser = lower.ends_with(r"\google\chrome\user data")
                || lower.ends_with(r"\microsoft\edge\user data");
            let firefox = lower.ends_with(r"\mozilla\firefox\profiles");
            if browser || firefox {
                if parts.len() < 3
                    || !(cache(parts[1]) || firefox && parts[1] == "cache2")
                    || !(firefox
                        || parts[0] == "default"
                        || parts[0]
                            .strip_prefix("profile ")
                            .is_some_and(|s| s.parse::<u32>().is_ok()))
                {
                    return None;
                }
                if parts.iter().any(|s| {
                    ["cookies", "login data", "bookmarks", "sessions"]
                        .iter()
                        .any(|x| s.starts_with(x))
                }) {
                    return None;
                }
                ("browser", "浏览器纯缓存", Low)
            } else if app == "code" && parts.len() > 1 && cache(parts[0]) {
                ("editor", "VS Code 缓存", Low)
            } else if matches!(app, "cloudmusic" | "dingtalk" | "notion" | "orca") {
                if sensitive(rel)
                    || parts.iter().any(|s| {
                        matches!(
                            *s,
                            "download"
                                | "downloads"
                                | "music"
                                | "file"
                                | "chat"
                                | "session"
                                | "database"
                                | "data"
                        )
                    })
                {
                    ("protected", "应用用户数据", Protected)
                } else if parts.len() > 1 && cache(parts[0]) {
                    ("app", "应用纯缓存", Medium)
                } else {
                    return None;
                }
            } else {
                return None;
            }
        }
        Pip | Uv | Npm | Bun => {
            detail = "下载缓存，重建需要重新联网下载".into();
            ("packages", "开发工具下载缓存", Medium)
        }
        Project => {
            let pos = parts[..parts.len() - 1]
                .iter()
                .position(|s| matches!(*s, "node_modules" | ".venv" | "target" | "__pycache__"))?;
            let project = format!(r"{}\{}", root, parts[..pos].join("\\"));
            let (id, title, cost) = match parts[pos] {
                "__pycache__" if name.ends_with(".pyc") => {
                    ("bytecode", "Python 字节码", "再次导入时编译")
                }
                "target" => ("build", "项目构建产物", "需完整重新编译"),
                "node_modules" | ".venv" => ("dependency", "已安装依赖", "需联网按锁文件重新安装"),
                _ => return None,
            };
            detail = format!("项目根 {project}，{cost}");
            (id, title, if id == "bytecode" { Low } else { High })
        }
        Home if parts.len() > 1
            && [
                "chromium-",
                "firefox-",
                "webkit-",
                "chromium_headless_shell-",
            ]
            .iter()
            .any(|s| parts[0].starts_with(s)) =>
        {
            detail = format!("独立浏览器根 {root}，需按项目版本重新下载");
            ("browser-runtime", "Playwright 浏览器", High)
        }
        Downloads if parts.len() == 1 && (name.ends_with(".msi") || name.ends_with(".exe")) => {
            ("installer", "旧独立安装包", High)
        }
        Recent if parts.len() == 1 && name.ends_with(".lnk") => {
            ("privacy", "隐私痕迹 · 最近项目", High)
        }
        _ => return None,
    };
    if detail.is_empty() {
        detail = format!("匹配 {title}，{rel}");
    }
    Some(Rule {
        id,
        title,
        risk,
        detail,
    })
}

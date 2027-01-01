// SPDX-License-Identifier: GPL-3.0-or-later
use crate::registry::{Rows, WindowsRegistry};
use kleno_domain::{
    AppInstallSource::*, CandidateId, InstalledApp, SizeMetrics, VirtualRegistry, WslClassification,
};
use std::{collections::HashMap, io};

fn guid(s: &str) -> Option<String> {
    let s = s.strip_prefix('{')?.strip_suffix('}')?;
    (s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        }))
    .then(|| format!("{{{}}}", s.to_ascii_uppercase()))
}

fn absolute(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 3
        && b[0].is_ascii_alphabetic()
        && &b[1..3] == b":\\"
        && !path[3..].contains([':', '/', '%', '"', '\0'])
        && path[3..]
            .split('\\')
            .all(|s| !s.is_empty() && !s.ends_with(['.', ' ']))
}

#[cfg(windows)]
pub(crate) fn local(path: &str) -> bool {
    if !absolute(path) || !crate::fs::volume::local_path(path) {
        return false;
    }
    let Some(dir) = std::path::Path::new(path).parent() else {
        return false;
    };
    crate::fs::native::check_parents(dir).is_ok()
}

enum Command<'a> {
    Msi(String),
    Exe(&'a str),
    Missing,
    Rejected,
}

fn parse(command: &str) -> Command<'_> {
    let command = command.trim();
    if command.is_empty() {
        return Command::Missing;
    }
    if command.contains(['|', '&', ';', '<', '>', '^', '\r', '\n', '\0', '\u{60}']) {
        return Command::Rejected;
    }
    let (path, args) = if let Some(q) = command.strip_prefix('"') {
        match q.split_once('"') {
            Some((p, a)) if a.is_empty() || a.starts_with(char::is_whitespace) => (p, a),
            _ => return Command::Rejected,
        }
    } else {
        command
            .split_once(char::is_whitespace)
            .unwrap_or((command, ""))
    };
    let leaf = path
        .rsplit('\\')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if matches!(leaf.as_str(), "msiexec" | "msiexec.exe") {
        if path.contains(['\\', '/']) {
            return Command::Rejected;
        }
        let args = args.trim().to_ascii_lowercase();
        if let Some(arg) = args.strip_prefix("/x").or_else(|| args.strip_prefix("/i"))
            && let Some(code) = guid(arg.trim())
        {
            return Command::Msi(code);
        }
        return Command::Rejected;
    }
    let args = args.trim().to_ascii_lowercase();
    if !absolute(path)
        || !args.is_empty()
        || !leaf.ends_with(".exe")
        || matches!(
            leaf.as_str(),
            "cmd.exe"
                | "powershell.exe"
                | "pwsh.exe"
                | "wscript.exe"
                | "cscript.exe"
                | "mshta.exe"
                | "rundll32.exe"
                | "regsvr32.exe"
                | "wsl.exe"
                | "bash.exe"
                | "explorer.exe"
                | "python.exe"
                | "node.exe"
        )
    {
        return Command::Rejected;
    }
    Command::Exe(path)
}

fn verify(path: &str) -> &'static str {
    #[cfg(windows)]
    if local(path) {
        return match std::fs::symlink_metadata(path) {
            Ok(m)
                if m.is_file() && crate::fs::file_proof(path).is_ok_and(|p| p.link_count == 1) =>
            {
                "verified"
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => "missing",
            _ => "unknown",
        };
    }
    let _ = path;
    "unknown"
}

#[cfg(windows)]
mod packages;
#[cfg(windows)]
pub(crate) use packages::packages;
mod proof;
pub use proof::{AppProof, inventory};

struct Record {
    app: InstalledApp,
    code: String,
    status: &'static str,
    exe: String,
}

fn registered(key: &str, values: Rows) -> Option<Record> {
    let map: HashMap<_, _> = values
        .into_iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v))
        .collect();
    let get = |k: &str| map.get(k).map(String::as_str).unwrap_or("").trim();
    let field = |k: &str| (!get(k).is_empty()).then(|| get(k).to_owned());
    let name = field("displayname")?;
    let mut code = guid(get("productcode")).or_else(|| guid(key.rsplit('\\').next()?));
    let mut exe = String::new();
    let mut msi = get("windowsinstaller") == "1";
    let mut status = match parse(get("uninstallstring")) {
        Command::Msi(id) if code.as_ref().is_none_or(|c| c == &id) => {
            code = Some(id);
            msi = true;
            "msi"
        }
        Command::Exe(p) => {
            exe = p.into();
            verify(p)
        }
        Command::Missing if msi && code.is_some() => "msi",
        Command::Missing if get("quietuninstallstring").is_empty() => "missing",
        _ => "unknown",
    };
    if status == "missing" && !get("quietuninstallstring").is_empty() {
        status = "unknown";
    }
    let component = get("systemcomponent") == "1"
        || !get("parentkeyname").is_empty()
        || matches!(get("releasetype"), "Update" | "Security Update" | "Hotfix");
    let size = get("estimatedsize")
        .parse::<u64>()
        .unwrap_or_default()
        .saturating_mul(1024);
    let app = InstalledApp {
        id: CandidateId(key.into()),
        name,
        publisher: field("publisher"),
        version: field("displayversion"),
        install_location: field("installlocation"),
        source: if msi { Msi } else { Win32Registry },
        wsl: WslClassification::None,
        size: SizeMetrics {
            logical_bytes: size,
            ..Default::default()
        },
        requires_admin: key.starts_with("HKLM"),
        protected_reason: if component {
            Some("系统组件或更新".into())
        } else {
            (status == "unknown").then(|| "卸载指令无法安全验证".into())
        },
    };
    Some(Record {
        app,
        code: code.unwrap_or_default(),
        status,
        exe,
    })
}

fn records() -> (Vec<Record>, bool) {
    let mut complete = true;
    let mut result = vec![];
    // The 32-bit view maps to WOW6432Node. Do not redirect the path twice.
    for hive in ["HKLM64", "HKLM32", "HKCU"] {
        let root = format!(r"{hive}\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
        let keys = match WindowsRegistry.values(&format!(r"{root}\*")) {
            Ok(values) => values,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                complete = false;
                continue;
            }
        };
        for (child, _) in keys {
            let key = format!(r"{root}\{child}");
            match WindowsRegistry.values(&key) {
                Ok(values) => {
                    if let Some(row) = registered(&key, values) {
                        result.push(row)
                    }
                }
                Err(_) => complete = false,
            }
        }
    }
    #[cfg(windows)]
    for (id, name) in packages(false) {
        let app = InstalledApp {
            id: CandidateId(id.clone()),
            name,
            publisher: None,
            version: id.split('_').nth(1).map(str::to_owned),
            install_location: None,
            source: StoreMsix,
            wsl: WslClassification::None,
            size: SizeMetrics::default(),
            requires_admin: false,
            protected_reason: Some("Store 应用由系统管理".into()),
        };
        result.push(Record {
            app,
            code: String::new(),
            status: "store",
            exe: String::new(),
        });
    }
    (result, complete)
}

pub fn installed_apps() -> io::Result<Vec<InstalledApp>> {
    Ok(records().0.into_iter().map(|r| r.app).collect())
}

// Numeric prefixes preserve grouping even for unordered fixture maps. Never export raw arguments.
pub(crate) fn rows(apps: &[AppProof]) -> Rows {
    let mut out = vec![];
    for (i, r) in apps.iter().enumerate() {
        let a = r.app.clone();
        for (k, v) in [
            ("Key", a.id.0),
            ("Hive", r.hive.into()),
            ("Scope", r.scope.into()),
            ("View", r.view.to_string()),
            ("Sid", r.sid.clone().unwrap_or_default()),
            ("Complete", r.complete.to_string()),
            ("UserMsi", r.user_msi.to_string()),
            ("DisplayName", a.name),
            ("Publisher", a.publisher.unwrap_or_default()),
            ("DisplayVersion", a.version.unwrap_or_default()),
            ("InstallLocation", a.install_location.unwrap_or_default()),
            ("Bytes", a.size.logical_bytes.to_string()),
            ("Protected", a.protected_reason.unwrap_or_default()),
            ("ProductCode", r.code.clone()),
            ("Status", r.status.into()),
            ("Exe", r.exe.clone()),
            ("Source", format!("{:?}", a.source)),
        ] {
            if !v.is_empty() {
                out.push((format!("{i}:{k}"), v));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_commands() {
        let code = "{ABCDEF12-3456-7890-ABCD-123456789012}";
        assert!(
            matches!(parse(&format!("MsiExec.exe /I{}",code.to_lowercase())),Command::Msi(id) if id==code)
        );
        assert!(matches!(
            parse(r#""Z:\Test App\remove.exe""#),
            Command::Exe(r"Z:\Test App\remove.exe")
        ));
        for bad in [
            r"msiexec /X{123}",
            r"Z:\remove.exe /u",
            r"\\server\msiexec.exe /X{ABCDEF12-3456-7890-ABCD-123456789012}",
            r"Z:\remove.exe | whoami",
            r"Z:\cmd.exe /c a",
            r"Z:\x.exe foo.ps1",
            r"\\share\x.exe",
            r"Z:\..\x.exe",
            r"wsl --unregister distro",
            r"Z:\x.exe && del",
        ] {
            assert!(matches!(parse(bad), Command::Rejected), "{bad}");
        }
    }
}

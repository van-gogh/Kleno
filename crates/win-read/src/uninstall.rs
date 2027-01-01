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
    use std::{os::windows::fs::MetadataExt, path::Path};
    use windows::{Win32::Storage::FileSystem::GetDriveTypeW, core::HSTRING};
    if !absolute(path) {
        return false;
    }
    // SAFETY: Validated ASCII drive prefix, terminated UTF-16 root lives through GetDriveTypeW.
    if unsafe { GetDriveTypeW(&HSTRING::from(&path[..3])) } != 3 {
        return false;
    }
    for parent in Path::new(path).ancestors().skip(1) {
        match parent.symlink_metadata() {
            Ok(m) if m.file_attributes() & 0x400 == 0 => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            _ => return false,
        }
    }
    true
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
        if path.contains(['\\', '/']) && !absolute(path) {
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
    let args = args.to_ascii_lowercase();
    if !absolute(path)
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
        || [
            ".cmd",
            ".bat",
            ".ps1",
            ".vbs",
            ".js",
            "--unregister",
            "powershell",
            "cmd.exe",
            "javascript:",
        ]
        .iter()
        .any(|s| args.contains(s))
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
                if m.is_file()
                    && std::os::windows::fs::MetadataExt::file_attributes(&m) & 0x400 == 0 =>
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

// Cargo's frozen windows features omit ApplicationModel and Foundation_Collections.
// Use the OS WinRT projection with fixed scripts and no registry/user input.
#[cfg(windows)]
pub(crate) fn packages(startup: bool) -> Rows {
    use std::{os::windows::process::CommandExt, process::Command};
    let Ok(root) = crate::known_folders::shell_folder("Windows") else {
        return vec![];
    };
    let script = r#"
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$manager = [Windows.Management.Deployment.PackageManager,Windows.Management.Deployment,ContentType=WindowsRuntime]::new()
foreach ($p in $manager.FindPackagesForUser('')) {
    try {
        if ($p.IsFramework -or $p.IsResourcePackage) { continue }
        $id = $p.Id.FullName
        if ($startup) {
            $file = [IO.Path]::Combine($p.InstalledLocation.Path,'AppxManifest.xml')
            $r = [Xml.XmlReader]::Create($file)
            try {
                while ($r.Read()) {
                    if ($r.LocalName -eq 'StartupTask' -and $r.GetAttribute('TaskId')) {
                        $id + [char]9 + $r.GetAttribute('TaskId')
                    }
                }
            } finally { $r.Dispose() }
        } else { $id + [char]9 + $p.Id.Name }
    } catch {}
}
"#;
    let mode = if startup {
        "$startup=$true;"
    } else {
        "$startup=$false;"
    };
    let Ok(out) = Command::new(root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
        .creation_flags(0x08000000)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("{mode}{script}"),
        ])
        .output()
    else {
        return vec![];
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|s| {
            let (id, name) = s.split_once('\t')?;
            Some((id.into(), name.into()))
        })
        .collect()
}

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

fn records() -> Vec<Record> {
    let mut result = vec![];
    // The 32-bit view maps to WOW6432Node. Do not redirect the path twice.
    for hive in ["HKLM64", "HKLM32", "HKCU"] {
        let root = format!(r"{hive}\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
        for (child, _) in WindowsRegistry
            .values(&format!(r"{root}\*"))
            .unwrap_or_default()
        {
            let key = format!(r"{root}\{child}");
            if let Ok(values) = WindowsRegistry.values(&key)
                && let Some(row) = registered(&key, values)
            {
                result.push(row)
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
    result
}

pub fn installed_apps() -> io::Result<Vec<InstalledApp>> {
    Ok(records().into_iter().map(|r| r.app).collect())
}

// Numeric prefixes preserve grouping even for unordered fixture maps. Never export raw arguments.
pub(crate) fn rows() -> Rows {
    let mut out = vec![];
    for (i, r) in records().into_iter().enumerate() {
        let a = r.app;
        for (k, v) in [
            ("Key", a.id.0),
            ("DisplayName", a.name),
            ("Publisher", a.publisher.unwrap_or_default()),
            ("DisplayVersion", a.version.unwrap_or_default()),
            ("InstallLocation", a.install_location.unwrap_or_default()),
            ("Bytes", a.size.logical_bytes.to_string()),
            ("Protected", a.protected_reason.unwrap_or_default()),
            ("ProductCode", r.code),
            ("Status", r.status.into()),
            ("Exe", r.exe),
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
            parse(r#""Z:\Test App\remove.exe" /u"#),
            Command::Exe(r"Z:\Test App\remove.exe")
        ));
        for bad in [
            r"msiexec /X{123}",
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

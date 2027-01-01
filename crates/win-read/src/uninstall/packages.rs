// SPDX-License-Identifier: GPL-3.0-or-later
use super::Rows;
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

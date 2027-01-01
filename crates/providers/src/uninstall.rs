// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::*;
use std::collections::{BTreeMap, HashMap, HashSet};

mod evidence;
#[cfg(test)]
mod tests;

type Folders = HashMap<String, String>;

fn norm(s: &str) -> String {
    s.trim()
        .trim_matches('"')
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

fn below(path: &str, base: &str) -> bool {
    !base.is_empty()
        && (path == base
            || path
                .strip_prefix(base)
                .is_some_and(|tail| tail.starts_with('\\')))
}

struct Entry {
    app: InstalledApp,
    code: String,
    status: String,
    exe: String,
}

fn read_apps(reg: &dyn VirtualRegistry) -> Vec<Entry> {
    let mut rows = BTreeMap::<String, HashMap<String, String>>::new();
    for (key, v) in reg.values("@apps").unwrap_or_default() {
        if let Some((index, k)) = key.split_once(':') {
            rows.entry(index.into()).or_default().insert(k.into(), v);
        }
    }
    rows.into_values()
        .filter_map(|mut row| {
            let key = row.remove("Key")?;
            let app = InstalledApp {
                requires_admin: key.starts_with("HKLM"),
                id: CandidateId(key),
                name: row.remove("DisplayName")?,
                version: row.remove("DisplayVersion"),
                publisher: row.remove("Publisher"),
                install_location: row.remove("InstallLocation"),
                protected_reason: row.remove("Protected"),
                source: match row.get("Source").map(String::as_str) {
                    Some("StoreMsix") => AppInstallSource::StoreMsix,
                    Some("Msi") => AppInstallSource::Msi,
                    _ => AppInstallSource::Win32Registry,
                },
                size: SizeMetrics {
                    logical_bytes: row
                        .get("Bytes")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or_default(),
                    ..Default::default()
                },
                wsl: WslClassification::None,
            };
            Some(Entry {
                app,
                code: row.remove("ProductCode").unwrap_or_default(),
                status: row.remove("Status").unwrap_or_default(),
                exe: row.remove("Exe").unwrap_or_default(),
            })
        })
        .collect()
}

fn clue(name: String, path: String, admin: bool) -> Entry {
    Entry {
        app: InstalledApp {
            id: CandidateId(norm(&path)),
            name,
            publisher: None,
            version: None,
            install_location: Some(path),
            source: AppInstallSource::Unregistered,
            wsl: WslClassification::None,
            size: SizeMetrics::default(),
            requires_admin: admin,
            protected_reason: Some("未注册线索，需人工核实".into()),
        },
        code: String::new(),
        status: String::new(),
        exe: String::new(),
    }
}

fn add_clues(
    entries: &mut Vec<Entry>,
    roots: &Folders,
    fs: &dyn VirtualFs,
    reg: &dyn VirtualRegistry,
) {
    let mut locations: HashSet<_> = entries
        .iter()
        .filter_map(|e| e.app.install_location.as_deref().map(norm))
        .collect();
    for key in [
        "ProgramFiles",
        "ProgramFilesX86",
        "Programs",
        "CommonPrograms",
    ] {
        let Some(root) = roots.get(key) else { continue };
        let menu = key.ends_with("Programs");
        for path in fs.list(root).unwrap_or_default() {
            let lower = norm(&path);
            if menu && lower.ends_with(".lnk") {
                let Some((state, target)) = reg
                    .values(&format!("@link:{path}"))
                    .unwrap_or_default()
                    .pop()
                else {
                    continue;
                };
                let normalized = norm(&target);
                if state == "missing"
                    || (state == "present"
                        && norm(&target).ends_with(".exe")
                        && !locations.iter().any(|dir| below(&normalized, dir)))
                {
                    let name = path
                        .rsplit('\\')
                        .next()
                        .unwrap_or("")
                        .rsplit_once('.')
                        .map_or("", |p| p.0);
                    let mut hint = clue(name.into(), path, key == "CommonPrograms");
                    hint.status = state;
                    hint.exe = target;
                    entries.push(hint);
                }
            } else if !menu && lower.ends_with(".exe") {
                let Some((dir, _)) = path.rsplit_once('\\') else {
                    continue;
                };
                let folder = norm(dir);
                if folder == norm(root)
                    || folder.split('\\').any(|s| {
                        matches!(
                            s,
                            "windowsapps" | "common files" | "microsoft" | "windows defender"
                        )
                    })
                {
                    continue;
                }
                if !locations.iter().any(|d| below(&folder, d)) && locations.insert(folder) {
                    entries.push(clue(
                        dir.rsplit('\\').next().unwrap_or(dir).into(),
                        dir.into(),
                        true,
                    ));
                }
            }
        }
    }
}

fn protect(e: &mut Entry, distros: &[String], roots: &Folders) {
    let app = &mut e.app;
    let dir = norm(app.install_location.as_deref().unwrap_or(""));
    let name = norm(&app.name);
    let exe = norm(&e.exe);
    let wsl = |s: &str| {
        s.contains("windows subsystem for linux")
            || s.contains("windowssubsystemforlinux")
            || s.contains("适用于 linux 的 windows 子系统")
            || s.split([' ', '\\', '.', '-']).any(|word| word == "wsl")
    };
    let id = norm(&app.id.0);
    let reason = if [&dir, &name, &exe, &id]
        .iter()
        .any(|s| s.contains(".vhdx") || s.split('\\').any(|x| x == "lxss"))
        || distros.iter().any(|d| below(&dir, d) || below(&exe, d))
        || app.wsl == WslClassification::DistroData
    {
        app.wsl = WslClassification::DistroData;
        "WSL 发行版登记或虚拟磁盘，禁止清理"
    } else if wsl(&id) || wsl(&name) || wsl(&dir) || wsl(&exe) {
        app.wsl = if dir.ends_with(".lnk") && e.status == "missing" {
            WslClassification::OrphanedShortcut
        } else {
            WslClassification::Feature
        };
        "WSL 功能或快捷方式，禁止卸载发行版"
    } else if roots
        .get("Windows")
        .is_some_and(|r| below(&dir, &norm(r)) || below(&exe, &norm(r)))
        || [&dir, &name, &exe].iter().any(|s| {
            ["driver", "驱动", ".sys", "system32", "系统组件"]
                .iter()
                .any(|token| s.contains(token))
        })
    {
        "驱动或系统组件，禁止清理"
    } else if app.source == AppInstallSource::StoreMsix {
        "Store 应用由系统管理"
    } else if e.status == "unknown" {
        "卸载指令无法安全验证"
    } else {
        return;
    };
    app.protected_reason = Some(reason.into());
}

fn dedup(entries: Vec<Entry>) -> Vec<Entry> {
    let mut owners = HashMap::new();
    let mut groups = BTreeMap::<usize, Entry>::new();
    for (index, mut entry) in entries.into_iter().enumerate() {
        let keys = [
            (!entry.code.is_empty()).then(|| norm(&entry.code)),
            (entry.app.source == AppInstallSource::StoreMsix).then(|| norm(&entry.app.id.0)),
            entry.app.install_location.as_deref().map(norm),
        ];
        for (kind, value) in keys.into_iter().enumerate() {
            let Some(value) = value.filter(|v| !v.is_empty()) else {
                continue;
            };
            let Some(prev) = owners.insert((kind, value), index) else {
                continue;
            };
            let Some(mut old) = groups.remove(&prev) else {
                continue;
            };
            // Keep all aliases when one record bridges two previously separate groups.
            for owner in owners.values_mut().filter(|v| **v == prev) {
                *owner = index;
            }
            let rank = |e: &Entry| match e.status.as_str() {
                "msi" => 3,
                "verified" => 2,
                "missing" => 0,
                _ => 1,
            };
            if rank(&old) > rank(&entry) {
                std::mem::swap(&mut old, &mut entry);
            }
            entry.app.requires_admin |= old.app.requires_admin;
            entry.app.size.logical_bytes =
                entry.app.size.logical_bytes.max(old.app.size.logical_bytes);
            entry.app.protected_reason = entry.app.protected_reason.or(old.app.protected_reason);
            entry.app.install_location = entry.app.install_location.or(old.app.install_location);
            if old.app.wsl == WslClassification::DistroData
                || entry.app.wsl == WslClassification::None
            {
                entry.app.wsl = old.app.wsl;
            }
        }
        groups.insert(index, entry);
    }
    groups.into_values().collect()
}

pub fn scan(
    generation: ScanGeneration,
    fs: &dyn VirtualFs,
    registry: &dyn VirtualRegistry,
) -> UninstallScanSnapshot {
    let roots: Folders = registry
        .values("@folders")
        .unwrap_or_default()
        .into_iter()
        .collect();
    let mut entries = read_apps(registry);
    let lxss = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss";
    let mut distros = vec![];
    for (id, _) in registry.values(&format!(r"{lxss}\*")).unwrap_or_default() {
        let mut values: Folders = registry
            .values(&format!(r"{lxss}\{id}"))
            .unwrap_or_default()
            .into_iter()
            .collect();
        let path = values
            .remove("BasePath")
            .unwrap_or_else(|| format!(r"{lxss}\{id}"));
        distros.push(norm(path.trim_start_matches(r"\\?\")));
        let mut distro = clue(values.remove("DistributionName").unwrap_or(id), path, false);
        distro.app.wsl = WslClassification::DistroData;
        entries.push(distro);
    }
    add_clues(&mut entries, &roots, fs, registry);
    for entry in &mut entries {
        protect(entry, &distros, &roots);
    }
    let mut entries = dedup(entries);
    let leftovers = evidence::evaluate(&mut entries, &roots, fs, registry, generation);
    entries.sort_by_key(|e| std::cmp::Reverse(e.app.size.logical_bytes));
    UninstallScanSnapshot {
        generation,
        apps: entries.into_iter().map(|e| e.app).collect(),
        leftovers,
    }
}

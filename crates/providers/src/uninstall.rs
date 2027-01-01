// SPDX-License-Identifier: GPL-3.0-or-later
use crate::clean::{
    ScanFs,
    protection::{Protection, default_policy, unavailable},
    wsl::is_wsl,
};
use kleno_domain::*;
use std::collections::{BTreeMap, HashMap, HashSet};

pub mod evidence;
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
    sources: Vec<String>,
    user_msi: bool,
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
                sources: vec![app.id.0.clone()],
                user_msi: app.id.0.starts_with("HKCU\\")
                    && row.get("Scope").is_some_and(|v| v == "user")
                    && row.get("Sid").is_some_and(|v| v.starts_with("S-1-5-21-"))
                    && ["Complete", "UserMsi"]
                        .iter()
                        .all(|k| row.get(*k).is_some_and(|v| v == "true")),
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
        sources: vec![],
        user_msi: false,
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

mod clues;
fn protect(e: &mut Entry, guard: &Protection<'_>, roots: &Folders) {
    let app = &mut e.app;
    let dir = norm(app.install_location.as_deref().unwrap_or(""));
    let name = norm(&app.name);
    let exe = norm(&e.exe);
    let id = norm(&app.id.0);
    let fields = [&dir, &name, &exe, &id];
    app.requires_admin |= ["ProgramFiles", "ProgramFilesX86", "ProgramData", "Windows"]
        .iter()
        .filter_map(|k| roots.get(*k))
        .any(|r| below(&dir, &norm(r)) || below(&exe, &norm(r)));
    let reason = if [&dir, &name, &exe, &id]
        .iter()
        .any(|s| s.contains(".vhdx") || s.split('\\').any(|x| x == "lxss"))
        || guard
            .wsl
            .distros
            .iter()
            .any(|(_, d)| below(&dir, &norm(d)) || below(&exe, &norm(d)))
        || app.wsl == WslClassification::DistroData
    {
        app.wsl = WslClassification::DistroData;
        "WSL 发行版登记或虚拟磁盘，禁止清理"
    } else if fields.iter().any(|s| is_wsl(s) || guard.wsl.associated(s)) {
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
    } else if fields.iter().any(|v| {
        crate::startup::check::security(v)
            || ["kleno", "orca", "codex", "bidsys"]
                .iter()
                .any(|s| v.contains(s))
    }) {
        "安全产品或内置保护应用"
    } else if guard.policy.protection.apps.iter().any(|a| {
        a.identity.eq_ignore_ascii_case(&id)
            || (!e.code.is_empty() && a.identity.eq_ignore_ascii_case(&e.code))
    }) {
        "用户保护名单中的应用身份"
    } else if guard.wsl.incomplete {
        "WSL 登记读取不完整"
    } else if app.requires_admin {
        "需管理员，请在 Windows 已安装的应用处理"
    } else if let Some(r) = [&dir, &exe]
        .iter()
        .filter(|s| !s.is_empty())
        .find_map(|s| guard.reason(s))
    {
        r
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
            entry.sources.extend(old.sources);
            entry.user_msi = false;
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
    scan_catalog(
        generation,
        &ScanFs {
            fs,
            registry,
            proof: &unavailable,
        },
        &default_policy(),
    )
    .snapshot
}

pub struct UninstallReport {
    pub snapshot: UninstallScanSnapshot,
    /// All pre-dedup keys. Select AppProof by exact key, never by product title.
    pub sources: HashMap<CandidateId, Vec<String>>,
    pub residuals: HashMap<CandidateId, FileProof>,
}

pub fn scan_catalog(
    generation: ScanGeneration,
    input: &ScanFs<'_>,
    policy: &PolicySnapshot,
) -> UninstallReport {
    let registry = input.registry;
    let roots: Folders = registry
        .values("@folders")
        .unwrap_or_default()
        .into_iter()
        .collect();
    let guard = Protection::new(input, policy);
    let mut entries = read_apps(registry);
    for (name, path) in &guard.wsl.distros {
        let mut distro = clue(name.clone(), path.clone(), false);
        distro.app.wsl = WslClassification::DistroData;
        entries.push(distro);
    }
    clues::add_clues(&mut entries, &roots, input.fs, registry);
    for entry in &mut entries {
        protect(entry, &guard, &roots)
    }
    let mut entries = dedup(entries);
    let (leftovers, residuals) =
        evidence::evaluate(&mut entries, &roots, input, &guard, generation);
    entries.sort_by_key(|e| std::cmp::Reverse(e.app.size.logical_bytes));
    let sources = entries
        .iter_mut()
        .map(|e| (e.app.id.clone(), std::mem::take(&mut e.sources)))
        .collect();
    UninstallReport {
        sources,
        residuals,
        snapshot: UninstallScanSnapshot {
            generation,
            apps: entries.into_iter().map(|e| e.app).collect(),
            leftovers,
        },
    }
}

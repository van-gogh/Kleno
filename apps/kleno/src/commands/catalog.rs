// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use clean::protection::Protection;
pub(super) fn with_fs<T>(f: impl FnOnce(&clean::ScanFs) -> T) -> T {
    captured(|fs, _| f(fs))
}
fn captured<T>(f: impl FnOnce(&clean::ScanFs, &registry::ScanRegistry) -> T) -> T {
    let fs = WindowsFs;
    let registry = registry::ScanRegistry::default();
    f(
        &clean::ScanFs {
            fs: &fs,
            registry: &registry,
            proof: &|p| fs.scan_proof(p),
        },
        &registry,
    )
}
pub(super) fn proof(path: &str) -> std::io::Result<FileProof> {
    let fs = WindowsFs;
    fs.scan_proof(path)
}
pub(super) fn valid(p: &PolicySnapshot, f: &FileProof) -> bool {
    with_fs(|fs| {
        Protection::new(fs, p)
            .check(
                f.final_path.to_str().unwrap_or_default(),
                f.attributes & 16 != 0,
            )
            .is_ok_and(|v| v == *f)
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lock {
    id: CandidateId,
}
pub(super) fn locks(host: &Host, v: Value) -> Res<Value> {
    let Lock { id } = serde_json::from_value(v).map_err(|_| InvalidRequest)?;
    if id.0.len() > 128 {
        return Err(InvalidRequest);
    }
    let s = host.lock()?;
    let f = s.locks.get(&id).ok_or(Stale)?;
    if !valid(&s.config.policy, f) {
        return Err(Protected);
    }
    let path = f.final_path.to_str().ok_or(Protected)?.to_owned();
    drop(s);
    output(restart_manager::query_mapped_file(&path).map_err(|_| Conflict)?)
}
pub(super) fn scan(host: &Host, source: &'static str) -> Res<Value> {
    let (g, mut c) = {
        let mut s = host.lock()?;
        (s.begin(source)?, s.config.clone())
    };
    let t = now();
    c.policy.temp_cutoff_ms = clean::temp_cutoff(t, c.settings.scan.temp_age_days);
    let p = &c.policy;
    captured(|fs, _registry| match source {
        "clean" => {
            let r = clean::scan_catalog(g, fs, p, t);
            let guard = Protection::new(fs, p);
            let mut locks = HashMap::new();
            for i in &r.snapshot.candidates {
                if let Some(f) = r.proofs.get(&i.id).cloned().or_else(|| {
                    if i.size.is_reparse_point || i.size.is_cloud_placeholder {
                        return None;
                    }
                    guard.check(&i.display_path, false).ok()
                }) {
                    locks.insert(i.id.clone(), f);
                }
            }
            let mut s = host.lock()?;
            s.current(source, g)?;
            s.locks = locks;
            #[cfg(feature = "full-write")]
            for i in &r.snapshot.candidates {
                if let Some(f) = r.proofs.get(&i.id) {
                    s.write.records.insert(
                        i.id.clone(),
                        plans::Record {
                            source,
                            g,
                            item: i.clone(),
                            file: f.clone(),
                            target: None,
                            action: ActionKind::QuarantineIsolate,
                            key: String::new(),
                            expected: Value::Null,
                        },
                    );
                }
            }
            output(r.snapshot)
        }
        "disk" => {
            let path = known_folders::folder("Profile").map_err(|_| Protected)?;
            let mut r = disk::scan_catalog(g, fs, path.to_str().ok_or(Protected)?, 20, p);
            for node in &mut r.snapshot.nodes {
                if r.catalog.get(&node.id).is_some_and(|f| {
                    f.final_path.extension().is_some_and(|ext| {
                        ["lnk", "url", "scf", "library-ms", "search-ms"]
                            .iter()
                            .any(|e| ext.eq_ignore_ascii_case(e))
                    })
                }) {
                    r.catalog.remove(&node.id);
                    node.can_reveal = false;
                }
            }
            host.lock()?.current(source, g)?;
            #[cfg(feature = "full-write")]
            {
                let mut s = host.lock()?;
                s.current(source, g)?;
                s.write.disk = r.catalog;
            }
            output(r.snapshot)
        }
        "startup" => {
            #[cfg(feature = "full-write")]
            let disabled = inventory::disabled(&c).unwrap_or_default();
            #[cfg(feature = "readonly-host")]
            let disabled = vec![];
            let r = startup::scan_catalog(g, fs, p, &disabled);
            host.lock()?.current(source, g)?;
            #[cfg(feature = "full-write")]
            let r = bind(host, g, r, &_registry.run.borrow())?;
            output(r.snapshot)
        }
        "uninstall" => {
            let r = uninstall::scan_catalog(g, fs, p);
            host.lock()?.current(source, g)?;
            #[cfg(feature = "full-write")]
            let r = apps(host, g, r, fs, p, &_registry.apps.borrow())?;
            output(r.snapshot)
        }
        _ => Err(InvalidRequest),
    })
}
#[cfg(feature = "full-write")]
fn apps(
    host: &Host,
    g: ScanGeneration,
    mut r: uninstall::UninstallReport,
    fs: &clean::ScanFs,
    p: &PolicySnapshot,
    proofs: &[kleno_win_read::uninstall::AppProof],
) -> Res<uninstall::UninstallReport> {
    let mut apps = HashMap::new();
    let guard = Protection::new(fs, p);
    for a in &r.snapshot.apps {
        let Some([key]) = r.sources.get(&a.id).map(Vec::as_slice) else {
            continue;
        };
        let Some(path) = a.install_location.as_ref() else {
            continue;
        };
        let Some(app) = proofs.iter().find(|v| v.key == *key) else {
            continue;
        };
        let Ok(dir) = guard.check(path.trim_end_matches('\\'), true) else {
            continue;
        };
        if key.is_empty()
            || app.directory.as_ref() != Some(&dir)
            || app.scope != "user"
            || app.sid.is_none()
        {
            continue;
        }
        apps.insert(
            a.id.clone(),
            ProtectedAppRecord {
                id: a.id.clone(),
                source: a.source,
                identity: key.clone(),
                scope: app.scope.into(),
                verified_roots: vec![dir.final_path.to_str().ok_or(Protected)?.to_owned()],
                exe_identity: None,
            },
        );
    }
    let mut s = host.lock()?;
    s.current("uninstall", g)?;
    // Only a verified pre-uninstall inventory can prove exclusive ownership.
    for row in &mut r.snapshot.leftovers {
        if let Some((owner, proof)) = s.write.prior.get(&row.candidate.display_path) {
            uninstall::evidence::confirm_owner(row, owner, proof, &r.residuals, true);
        }
    }
    s.write.apps = apps;
    Ok(r)
}
#[cfg(feature = "full-write")]
fn bind(
    host: &Host,
    g: ScanGeneration,
    mut r: startup::StartupReport,
    runs: &[registry::RunValue],
) -> Res<startup::StartupReport> {
    use ActionKind::*;

    let mut records = HashMap::new();
    for i in &mut r.snapshot.items {
        if !i.can_toggle || !i.enabled {
            continue;
        }
        let Some(b) = r.bindings.remove(&i.id) else {
            continue;
        };
        let (action, rule, expected) = match i.source {
            StartupSource::StartupFolder => (StartupLinkToggle, "link", Value::Null),
            StartupSource::ScheduledTask => (
                StartupTaskToggle,
                "task",
                ex::startup::task::proof(&b.key, &b.target).unwrap_or_default(),
            ),
            StartupSource::HkcuRun => (
                StartupRunToggle,
                "run",
                runs.iter()
                    .find(|v| v.name == b.key && v.command().as_ref() == Some(&i.display_command))
                    .map(|v| json!([v.bytes, v.value_type]))
                    .unwrap_or_default(),
            ),
            _ => continue,
        };
        if expected.is_null() && action != StartupLinkToggle {
            i.can_toggle = false;
            i.protected_reason = Some("无法核验启动配置".into());
            continue;
        }
        let mut item = CandidateItem::new(i.id.clone(), ModuleKind::Startup, i.name.clone());
        item.reversibility = Reversibility::RegistryBackup;
        item.risk = RiskLevel::Medium;
        item.rule_version = format!("startup/v1/{rule}");
        let file = b.link.unwrap_or_else(|| b.target.clone());
        item.display_path = file.final_path.to_str().ok_or(Protected)?.into();
        item.size.hard_link_count = file.link_count;
        records.insert(
            i.id.clone(),
            plans::Record {
                source: "startup",
                g,
                item,
                file,
                target: Some(b.target),
                action,
                key: b.key,
                expected,
            },
        );
    }
    let mut s = host.lock()?;
    s.current("startup", g)?;
    s.write.records.extend(records);
    Ok(r)
}

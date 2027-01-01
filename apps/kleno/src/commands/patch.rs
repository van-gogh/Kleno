// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
pub(super) struct Pick {
    pub kind: &'static str,
    pub f: FileProof,
    pub until: u64,
}
pub(super) fn validate(path: &str, kind: &str, p: &PolicySnapshot) -> Res<FileProof> {
    let f = catalog::proof(path).map_err(|_| Protected)?;
    if f.final_path.to_str() != Some(path)
        || f.link_count != 1
        || kleno_plan::protection::hard(&path.to_lowercase())
        || !catalog::valid(p, &f)
    {
        return Err(Protected);
    }
    if kind != "path" {
        Profile::private_parent(&f.final_path).map_err(|_| Protected)?
    }
    Ok(f)
}
fn picked<'a>(s: &'a Session, id: &CandidateId, kind: &str) -> Res<&'a FileProof> {
    let v = s
        .write
        .picked
        .get(id)
        .filter(|v| v.kind == kind && v.until > now())
        .ok_or(Stale)?;
    if validate(
        v.f.final_path.to_str().ok_or(Protected)?,
        kind,
        &s.config.policy,
    )? != v.f
    {
        return Err(Stale);
    }
    Ok(&v.f)
}
pub(super) fn apply(s: &Session, c: &mut Config, p: SettingsPatch) -> Res<()> {
    let n = &mut c.settings;
    let g = &mut n.general;
    let q = &mut n.quarantine;
    macro_rules! set {
        ($obj:ident, $($k:ident),*) => {
            $(if let Some(v) = p.$k { $obj.$k = v })*
        }
    }
    set!(g, start_tab, density, motion, read_only, close_behavior);
    set!(q, limit_mib, remind_at_percent, retention_days, reminders);
    set!(n, audit);
    if let Some(v) = p.temp_age_days {
        n.scan.temp_age_days = v
    }
    macro_rules! remove {
        ($list:expr,$key:ident,$ids:expr) => {
            for id in $ids.unwrap_or_default() {
                let index = $list.iter().position(|v| v.$key == id).ok_or(Stale)?;
                $list.remove(index);
            }
        };
    }
    remove!(n.protection.paths, id, p.remove_paths);
    remove!(n.protection.apps, id, p.remove_apps);
    remove!(q.volume_overrides, store_id, p.remove_vault_roots);
    for id in p.add_paths.unwrap_or_default() {
        let f = picked(s, &id, "path")?;
        n.protection.paths.push(ProtectedPathRecord {
            id,
            kind: if f.attributes & 16 != 0 {
                ProtectedPathKind::Directory
            } else {
                ProtectedPathKind::File
            },
            canonical_path: f.final_path.to_str().ok_or(Protected)?.into(),
            volume_guid: f.volume_guid.clone(),
            file_id: clean::protection::file_id(&f.file_id),
        })
    }
    for a in p.add_apps.unwrap_or_default() {
        s.current("uninstall", a.generation)?;
        let mut app = s.write.apps.get(&a.id).ok_or(Protected)?.clone();
        if n.protection.apps.iter().any(|r| r.identity == app.identity) {
            return Err(Conflict);
        }
        app.id = CandidateId(ex::store::random().map_err(|_| Protected)?);
        n.protection.apps.push(app)
    }
    for id in p.add_vault_roots.unwrap_or_default() {
        let f = picked(s, &id, "vault")?;
        q.volume_overrides.push(VolumeVaultOverride {
            volume_guid: f.volume_guid.clone(),
            store_id: id,
        })
    }
    if let Some(id) = p.backup_root {
        picked(s, &id, "backup")?;
        n.backup.root = id
    }
    Ok(())
}
pub(super) fn changes(s: &Session, c: &Config) -> Res<String> {
    let old = settings::view(&s.config, false);
    let next = settings::view(c, false);
    let mut msg = String::new();
    for v in old.protected_paths.iter().chain(&old.protected_apps) {
        if !next.protected_paths.contains(v) && !next.protected_apps.contains(v) {
            msg += &format!("移除保护：{} {}\n", v.label, v.scope)
        }
    }
    for v in &old.vaults {
        if !next.vaults.contains(v) {
            msg += &format!("停用仓位：{}\n", v.label)
        }
    }
    for v in next.vaults.iter().chain([&next.backup_root]) {
        if !old.vaults.contains(v) && *v != old.backup_root {
            let path = s
                .write
                .picked
                .get(&v.id)
                .map(|p| p.f.final_path.to_string_lossy().into_owned())
                .unwrap_or_else(|| v.label.clone());
            msg += &format!(
                "设置{}：{}\n",
                if *v == next.backup_root {
                    "备份位置"
                } else {
                    "隔离仓"
                },
                path
            )
        }
    }
    Ok(msg)
}
pub(super) fn register(s: &Session, c: &mut Config, p: &SessionPermit) -> Res<()> {
    let n = &c.settings;
    for r in &n.protection.paths {
        if s.write.picked.contains_key(&r.id) {
            picked(s, &r.id, "path")?;
        }
    }
    for (kind, id) in n
        .quarantine
        .volume_overrides
        .iter()
        .map(|r| ("vault", &r.store_id))
        .chain([("backup", &n.backup.root)])
    {
        if id.0 == "local" {
            continue;
        }
        let rows = c.roots["roots"].as_array_mut().ok_or(NeedsReview)?;
        if rows.iter().any(|v| v["id"] == id.0) {
            continue;
        }
        let parent = picked(s, id, kind)?;
        let row = Profile::register(p, parent, kind, id).map_err(|_| Protected)?;
        if rows.iter().any(|r| r["path"] == row["path"]) {
            return Err(Conflict);
        }
        rows.push(row)
    }
    if c.roots != s.config.roots {
        c.roots["revision"] = json!(s.config.roots["revision"].as_u64().ok_or(NeedsReview)? + 1)
    }
    Ok(())
}

// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
pub(super) fn view(c: &Config, changed: bool) -> SettingsView {
    let s = &c.settings;
    let q = &s.quarantine;
    let root = |id: &CandidateId, name: &str| {
        let label = c.roots["roots"]
            .as_array()
            .and_then(|rows| rows.iter().find(|v| v["id"] == id.0))
            .and_then(|v| v["path"].as_str())
            .map(str::to_owned)
            .unwrap_or_else(|| format!(r"%LOCALAPPDATA%\Kleno\{name}"));
        StoreView {
            id: id.clone(),
            volume_label: label.chars().take(2).collect(),
            label,
        }
    };
    SettingsView {
        revision: s.revision,
        general: s.general.clone(),
        scan: s.scan.clone(),
        audit: s.audit.clone(),
        vaults: q
            .volume_overrides
            .iter()
            .map(|v| root(&v.store_id, "Quarantine"))
            .collect(),
        backup_root: root(&s.backup.root, "RegistryBackups"),
        limit_mib: q.limit_mib,
        remind_at_percent: q.remind_at_percent,
        retention_days: q.retention_days,
        reminders: q.reminders,
        protected_paths: s
            .protection
            .paths
            .iter()
            .map(|r| ProtectedItemView {
                id: r.id.clone(),
                label: r.canonical_path.clone(),
                scope: match r.kind {
                    ProtectedPathKind::Directory => "文件夹",
                    _ => "文件",
                }
                .into(),
                invalid_reason: None,
            })
            .collect(),
        protected_apps: s
            .protection
            .apps
            .iter()
            .map(|r| ProtectedItemView {
                id: r.id.clone(),
                label: r
                    .verified_roots
                    .first()
                    .cloned()
                    .unwrap_or_else(|| r.identity.clone()),
                scope: "当前用户应用".into(),
                invalid_reason: None,
            })
            .collect(),
        corruption: c.health,
        invalidated_sources: if changed { vec!["all".into()] } else { vec![] },
    }
}
#[cfg(feature = "full-write")]
pub(super) use edit::*;
#[cfg(feature = "full-write")]
mod edit {
    use super::*;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct Change {
        revision: u32,
        patch: SettingsPatch,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct Revision {
        revision: u32,
    }
    pub(crate) fn modal<T>(h: &Host, f: impl FnOnce() -> Res<T>) -> Res<T> {
        {
            let mut s = h.lock()?;
            if s.write.dialog || s.running {
                return Err(Busy);
            }
            s.write.dialog = true;
        }
        let answer = f();
        h.lock()?.write.dialog = false;
        answer
    }
    pub(crate) fn approve(h: &Host, text: &str) -> Res<()> {
        modal(h, || {
            crate::native::confirm(text).then_some(()).ok_or(Cancelled)
        })
    }
    pub(crate) fn pick(h: &Host, kind: &'static str) -> Res<Value> {
        let rev = h.lock()?.config.settings.revision;
        let Some(label) = modal(h, || {
            crate::native::pick(kind == "path").map_err(|_| Protected)
        })?
        else {
            return Ok(Value::Null);
        };
        let mut s = h.lock()?;
        s.writable()?;
        if rev != s.config.settings.revision {
            return Err(Stale);
        }
        let f = patch::validate(&label, kind, &s.config.policy)?;
        let id = CandidateId(ex::store::random().map_err(|_| Protected)?);
        let expires_at_ms = now() + 300000;
        let v = PickedLocationView {
            id: id.clone(),
            volume_label: label.chars().take(2).collect(),
            label,
            expires_at_ms,
        };
        s.write.picked.retain(|_, p| p.until > now());
        if s.write.picked.len() >= 256 {
            return Err(Busy);
        }
        s.write.picked.insert(
            id,
            patch::Pick {
                kind,
                f,
                until: expires_at_ms,
            },
        );
        output(v)
    }
    pub(crate) fn exit(h: &Host, r: Revision) -> Res<Value> {
        approve(h, "下次启动退出安全只读？本次会话仍为只读。")?;
        let mut s = h.lock()?;
        let p = Profile::open().map_err(|_| NeedsReview)?;
        p.exit_next_start(s.config.policy.mode, r.revision, || true)
            .map_err(|_| Stale)?;
        s.config.settings = p.load().map_err(|_| NeedsReview)?.0;
        s.config.refresh(WriteMode::ReadOnlyPreference);
        s.generations.clear();
        s.locks.clear();
        s.write = Write::default();
        output(view(&s.config, true))
    }
    pub(crate) fn save(h: &Host, r: Change) -> Res<Value> {
        persist(h, r.revision, Some(r.patch))
    }
    pub(crate) fn reset(h: &Host, r: Revision) -> Res<Value> {
        persist(h, r.revision, None)
    }
    fn persist(h: &Host, rev: u32, patch: Option<SettingsPatch>) -> Res<Value> {
        let reset = patch.is_none();
        let mut next = {
            let s = h.lock()?;
            s.writable()?;
            if s.config.settings.revision != rev {
                return Err(Stale);
            }
            let mut next = s.config.clone();
            if let Some(p) = patch {
                patch::apply(&s, &mut next, p)?
            } else {
                next.settings = SettingsV1::default()
            }
            next.settings.revision = rev.checked_add(1).ok_or(NeedsReview)?;
            ex::store::decode(&serde_json::to_vec(&next.settings).map_err(|_| InvalidRequest)?)
                .map_err(|_| InvalidRequest)?;
            next
        };
        let msg = {
            let s = h.lock()?;
            patch::changes(&s, &next)?
        };
        if reset || !msg.is_empty() {
            approve(
                h,
                &format!(
                    "确认{}？旧仓和备份仍保留。\n{msg}",
                    if reset {
                        "恢复默认设置"
                    } else {
                        "更改设置"
                    }
                ),
            )?
        }
        let mut s = h.lock()?;
        s.writable()?;
        if s.config.settings.revision != rev {
            return Err(Stale);
        }
        let p = s.config.profile()?;
        let permit = s.config.permit(ActionKind::SettingsSave)?;
        let _lock = p.exclusive(&permit).map_err(|_| Busy)?;
        patch::register(&s, &mut next, &permit)?;
        if next.roots != s.config.roots {
            p.save_stores(&permit, &next.roots).map_err(|_| Conflict)?;
            s.config.roots = next.roots.clone();
        }
        p.save(&permit, &next.settings).map_err(|_| Conflict)?;
        next.refresh(if next.settings.general.read_only {
            WriteMode::ReadOnlyPreference
        } else {
            WriteMode::FullWriteUser
        });
        s.config = next;
        s.generations.clear();
        s.locks.clear();
        s.write = Write::default();
        output(view(&s.config, true))
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
#[derive(Clone)]
pub(super) struct Config {
    pub settings: SettingsV1,
    pub policy: PolicySnapshot,
    pub health: SettingsCorruptionState,
    pub roots: Value,
    #[cfg(feature = "full-write")]
    pub sid: Vec<u8>,
}
pub(super) struct Session {
    pub config: Config,
    pub running: bool,
    pub next: u32,
    pub generations: HashMap<&'static str, ScanGeneration>,
    pub locks: HashMap<CandidateId, FileProof>,
    #[cfg(feature = "full-write")]
    pub write: Write,
}
#[cfg(feature = "full-write")]
#[derive(Default)]
pub(super) struct Write {
    pub draft: Option<plans::Draft>,
    pub reports: HashMap<plans::Key, ExecutionReport>,
    pub cancel: bool,
    pub records: HashMap<CandidateId, plans::Record>,
    pub disk: HashMap<CandidateId, FileProof>,
    pub prior: HashMap<String, (CandidateId, FileProof)>,
    pub apps: HashMap<CandidateId, ProtectedAppRecord>,
    pub picked: HashMap<CandidateId, patch::Pick>,
    pub entries: Vec<inventory::Stored>,
    pub backups: Vec<inventory::Backup>,
    pub dialog: bool,
    pub last_reveal: u64,
}
pub(super) fn mode(build: bool, cli: bool, dev: bool, bad: bool, pref: bool) -> WriteMode {
    use WriteMode::*;
    if build {
        ReadOnlyBuild
    } else if cli {
        ReadOnlyCli
    } else if dev {
        ReadOnlyDev
    } else if bad {
        ReadOnlyCorrupt
    } else if pref {
        ReadOnlyPreference
    } else {
        FullWriteUser
    }
}
impl Session {
    pub fn load(cli: bool) -> Self {
        use SettingsCorruptionState::*;
        #[cfg(feature = "full-write")]
        let (settings, roots, health, sid) = {
            let account = ex::elevated_gate::account().ok().filter(|a| !a.1);
            let loaded = known_folders::local_app_data().and_then(|p| p.join("Kleno").try_exists());
            let result = match loaded {
                Ok(false) => Ok((SettingsV1::default(), ex::store::empty_stores())),
                Ok(true) => Profile::open().map_err(|_| Corrupt).and_then(|p| p.load()),
                Err(_) => Err(Corrupt),
            };
            if !cli
                && cfg!(feature = "custom-protocol")
                && account.is_some()
                && matches!(result, Err(Corrupt))
                && let Ok(profile) = Profile::open()
            {
                let _=profile.repair(||crate::native::confirm("设置损坏。是否备份损坏文件并恢复默认设置？将清除自定义保护名单，保留仓库与历史。重启后仍为安全只读。"));
            }
            let health = result.as_ref().err().copied().unwrap_or(Healthy);
            let (settings, roots) =
                result.unwrap_or_else(|_| (SettingsV1::default(), ex::store::empty_stores()));
            (
                settings,
                roots,
                health,
                account.map(|a| a.0).unwrap_or_default(),
            )
        };
        #[cfg(feature = "readonly-host")]
        let (settings, roots, health) = (SettingsV1::default(), json!({"roots":[]}), Healthy);
        let bad = health != Healthy;
        #[cfg(feature = "full-write")]
        let bad = bad || sid.is_empty();
        let mode = mode(
            cfg!(feature = "readonly-host"),
            cli,
            !cfg!(feature = "custom-protocol"),
            bad,
            settings.general.read_only,
        );
        let mut config = Config {
            settings,
            roots,
            health,
            policy: clean::protection::default_policy(),
            #[cfg(feature = "full-write")]
            sid,
        };
        config.refresh(mode);
        Self {
            config,
            next: 0,
            running: false,
            generations: HashMap::new(),
            locks: HashMap::new(),
            #[cfg(feature = "full-write")]
            write: Write::default(),
        }
    }
    pub fn issue(&mut self) -> Res<ScanGeneration> {
        self.next = self.next.checked_add(1).ok_or(NeedsReview)?;
        Ok(ScanGeneration(self.next))
    }
    pub fn begin(&mut self, source: &'static str) -> Res<ScanGeneration> {
        if self.running {
            return Err(Busy);
        }
        let g = self.issue()?;
        self.generations.insert(source, g);
        #[cfg(feature = "full-write")]
        {
            self.write.draft = None;
            self.write.records.retain(|_, r| r.source != source);
        }
        if source == "clean" {
            self.locks.clear()
        }
        Ok(g)
    }
    pub fn current(&self, k: &str, g: ScanGeneration) -> Res<()> {
        (self.generations.get(k) == Some(&g))
            .then_some(())
            .ok_or(Stale)
    }
    #[cfg(feature = "full-write")]
    pub fn writable(&self) -> Res<()> {
        if self.running || self.write.dialog {
            return Err(Busy);
        }
        if self.config.policy.mode != WriteMode::FullWriteUser {
            return Err(ReadOnly);
        }
        Ok(())
    }
}
impl Config {
    pub fn refresh(&mut self, mode: WriteMode) {
        let p = &mut self.policy;
        let s = &self.settings;
        p.revision = s.revision;
        p.mode = mode;
        #[cfg(feature = "full-write")]
        if mode == WriteMode::FullWriteUser {
            p.allowed_actions = ex::reviewed_actions()
        } else {
            p.allowed_actions.clear()
        }
        p.quota_bytes = u64::from(s.quarantine.limit_mib) << 20;
        p.vaults = s.quarantine.volume_overrides.clone();
        p.protection = s.protection.clone();
        p.known_roots = [
            "LocalAppData",
            "RoamingAppData",
            "Downloads",
            "Recent",
            "Profile",
        ]
        .into_iter()
        .filter_map(|k| {
            let path = known_folders::folder(k).ok()?;
            let f = catalog::proof(path.to_str()?).ok()?;
            (f.final_path == path && f.attributes & 16 != 0).then_some(path)
        })
        .collect();
        p.protected_roots = ["Windows", "ProgramData", "ProgramFiles", "ProgramFilesX86"]
            .into_iter()
            .filter_map(|k| known_folders::folder(k).ok())
            .collect();
    }
    pub fn info(&self) -> AppInfo {
        let p = &self.policy;
        use WriteMode::*;
        let reason = match p.mode {
            ReadOnlyBuild => "只读构建",
            ReadOnlyCli => "启动参数限制，本次会话只读",
            ReadOnlyDev => "开发来源只读",
            ReadOnlyCorrupt => "权限或配置无法验证，已停止写入",
            ReadOnlyPreference => "安全只读偏好已生效",
            FullWriteUser => "",
        };
        AppInfo {
            name: "Kleno".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            read_only: p.mode != FullWriteUser,
            mode: p.mode,
            allowed_actions: p.allowed_actions.clone(),
            blocked_reasons: if reason.is_empty() {
                vec![]
            } else {
                vec![reason.into()]
            },
            policy_revision: p.revision,
            temp_age_days: self.settings.scan.temp_age_days,
        }
    }
    #[cfg(feature = "full-write")]
    pub fn permit(&self, a: ActionKind) -> Res<SessionPermit> {
        SessionPermit::issue(&self.sid, &self.policy, a).map_err(|_| Protected)
    }
    #[cfg(feature = "full-write")]
    pub fn profile(&self) -> Res<Profile> {
        let profile = Profile::initialize(&self.permit(ActionKind::SettingsSave)?)
            .map_err(|_| NeedsReview)?;
        if profile.load().map_err(|_| NeedsReview)? != (self.settings.clone(), self.roots.clone()) {
            return Err(Stale);
        }
        Ok(profile)
    }
}

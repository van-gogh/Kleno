// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::{
    quarantine::{ntfs::*, *},
    store::{native::*, *},
};
use kleno_domain::*;
use std::{
    fs,
    path::{Path, PathBuf},
};
use windows::Win32::Storage::FileSystem::*;
// Preserve test failures (including assertions) while reporting only fixed stages and codes.
pub(crate) fn diagnose(test: fn(&mut &'static str) -> Result<()>) -> Result<()> {
    let mut stage = "sandbox";
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| test(&mut stage)));
    let code = match &result {
        Ok(Ok(())) => return Ok(()),
        Ok(Err(Error::Windows(w))) => w.code().0 as u32,
        Ok(Err(Error::Io(i))) => i
            .raw_os_error()
            .map_or(0x80004005, |c| 0x80070000 | (c as u32 & 65535)),
        Ok(Err(Error::Denied)) => 0xE0000001,
        Ok(Err(Error::Conflict)) => 0xE0000002,
        Ok(Err(Error::ReadOnlyHostBlocked)) => 0xE0000003,
        Ok(Err(Error::Json(_))) => 0xE0000004,
        Err(_) => 0x8000FFFF, // E_UNEXPECTED
    };
    eprintln!("stage={stage} HRESULT=0x{code:08X}");
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

pub(crate) fn sandbox() -> Result<PathBuf> {
    let root = require_guest();
    let path = Path::new(text(&root)?.strip_prefix(r"\\?\").ok_or(Error::Denied)?).join("private");
    mkdir(&path)?;
    Ok(path)
}
pub(crate) fn permit(action: ActionKind) -> Result<SessionPermit> {
    SessionPermit::issue(
        &elevated_gate::account()?.0,
        &PolicySnapshot {
            revision: 1,
            mode: WriteMode::FullWriteUser,
            allowed_actions: reviewed_actions(),
            rule_set: "v1".into(),
            known_roots: vec![],
            protected_roots: vec![],
            protection: Default::default(),
            wsl_roots: vec![],
            temp_cutoff_ms: None,
            vaults: vec![],
            quota_bytes: 2048 << 20,
        },
        action,
    )
}
pub(crate) fn proof(path: &Path) -> Result<FileProof> {
    let file = open(text(path)?, false, false)?;
    let i = snapshot(&file)?.identity;
    let mut info = FILE_STANDARD_INFO::default();
    // SAFETY: synthetic file remains open for this fixed-size metadata query.
    unsafe {
        GetFileInformationByHandleEx(
            handle(&file),
            FileStandardInfo,
            (&raw mut info).cast(),
            size_of::<FILE_STANDARD_INFO>() as _,
        )?
    }
    Ok(FileProof {
        volume_guid: "guest".into(),
        volume_serial: i.volume,
        file_id: i.id,
        final_path: path.into(),
        parent_id: snapshot(&open(text(path.parent().unwrap())?, true, false)?)?
            .identity
            .id,
        logical_bytes: i.bytes,
        allocated_bytes: info.AllocationSize as u64,
        modified_filetime: i.modified,
        link_count: 1,
        attributes: 0,
    })
}
pub(crate) fn request<T>(
    action: ActionKind,
    rule: &str,
    path: &Path,
    run: impl FnOnce(&Request) -> Result<T>,
) -> Result<T> {
    let clean = action == ActionKind::QuarantineIsolate;
    let mut item = CandidateItem::new(
        CandidateId(random()?),
        if clean {
            ModuleKind::Clean
        } else {
            ModuleKind::Startup
        },
        String::new(),
    );
    item.display_path = text(path)?.into();
    item.rule_version = rule.into();
    item.risk = RiskLevel::Medium;
    item.selected = true;
    item.reversibility = if clean || action == ActionKind::StartupLinkToggle {
        Reversibility::Quarantine
    } else {
        Reversibility::RegistryBackup
    };
    let plan = DraftPlan {
        generation: ScanGeneration(1),
        version: PlanVersion(1),
        items: vec![item],
    }
    .confirm(PlanVersion(1))
    .unwrap();
    run(&Request {
        plan: &plan,
        current: (plan.generation(), plan.version()),
        id: &plan.items()[0].id,
        permit: &permit(action)?,
        revalidate: &|i| ProtectionDecision {
            allowed: i.rule_version == rule,
            reason: None,
        },
    })
}
#[test]
#[ignore = "disposable standard-user guest only"]
fn guest_quarantine_lifecycle() -> Result<()> {
    let root = sandbox()?;
    let src = root.join("a.tmp");
    let sibling = root.join("b.tmp");
    fs::write(&src, b"original")?;
    fs::write(&sibling, b"sibling")?;
    let a = ActionKind::QuarantineIsolate;
    let vault = Vault::initialize(&permit(a)?, Some(&root))?;
    let isolate = |v: &Vault| {
        request(a, "clean/v1/temp", &src, |req| {
            v.isolate(req, &proof(&src)?, 7, 14)
        })
    };
    let first = isolate(&vault)?;
    drop(vault);
    let vault = Vault::open(&root.join(r"Kleno\Quarantine"))?;
    assert_eq!(vault.list()?[0].state, State::Committed);
    let g = ScanGeneration(1);
    let v = PlanVersion(2);
    let restore = || RestorePlan::issue(g, v, vec![first.clone()], |_| true).unwrap();
    let p = permit(ActionKind::QuarantineRestore)?;
    fs::write(&src, b"collision")?;
    assert_eq!(vault.restore(&p, restore(), |_| true)?, [State::Conflict]);
    assert_eq!(fs::read(&src)?, b"collision");
    fs::remove_file(&src)?;
    assert_eq!(vault.restore(&p, restore(), |_| true)?, [State::Restored]);
    assert_eq!(fs::read(&src)?, b"original");
    let id = isolate(&vault)?;
    let token = random()?;
    let issue = |input: &str| {
        PurgePlan::issue(g, PlanVersion(3), vec![id.clone()], |ids| {
            input == token && ids == [id.clone()]
        })
    };
    assert!(issue("wrong").is_err());
    assert_eq!(
        vault.purge(
            &permit(ActionKind::QuarantinePurge)?,
            issue(&token).unwrap(),
            |_| true
        )?,
        [State::Pending]
    );
    assert!(
        !root
            .join(r"Kleno\Quarantine")
            .join(format!("{}.isolated", id.0))
            .try_exists()?
    );
    assert_eq!(fs::read(sibling)?, b"sibling");
    Ok(())
}
#[test]
#[ignore = "disposable standard-user guest only"]
fn guest_settings_and_audit() -> Result<()> {
    diagnose(settings_case)
}
fn settings_case(stage: &mut &'static str) -> Result<()> {
    let dir = sandbox()?.join("Kleno");
    *stage = "profile";
    let profile = Profile::at(dir.clone(), true)?;
    let p = permit(ActionKind::SettingsSave)?;
    let (mut s, mut stores) = profile.load().unwrap();
    stores["revision"] = serde_json::json!(2);
    *stage = "stores";
    profile.save_stores(&p, &stores)?;
    *stage = "audit";
    for n in 0..3 {
        profile.log(
            &p,
            AuditEntryView {
                timestamp_ms: n,
                batch_id: None,
                reason_code: Some("S-1-secret".into()),
                action: ActionKind::SettingsSave,
                outcome: ExecutionOutcomeKind::Succeeded,
                count: 1,
                bytes: 0,
                mode: WriteMode::FullWriteUser,
            },
        )?
    }
    let page = profile.audit(&AuditQuery {
        limit: Some(2),
        ..Default::default()
    })?;
    assert_eq!(page.entries.len(), 2);
    assert!(page.entries.iter().all(|r| r.reason_code.is_none()));
    *stage = "settings";
    s.protection.paths.push(ProtectedPathRecord {
        id: CandidateId(random()?),
        kind: ProtectedPathKind::Directory,
        canonical_path: text(&dir)?.into(),
        volume_guid: "guest".into(),
        file_id: random()?,
    });
    s.revision = 2;
    s.general.read_only = true;
    profile.save(&p, &s)?;
    assert_eq!(profile.load().unwrap().0, s);
    *stage = "preferences";
    assert!(
        profile
            .exit_next_start(WriteMode::ReadOnlyCli, 2, || true)
            .is_err()
    );
    profile.exit_next_start(WriteMode::ReadOnlyPreference, 2, || true)?;
    assert!(!profile.load().unwrap().0.general.read_only);
    *stage = "corrupt";
    fs::write(dir.join("settings.json"), b"{")?;
    assert_eq!(profile.load().unwrap_err(), CorruptionState::Corrupt);
    assert!(profile.save(&p, &s).is_err());
    Ok(())
}

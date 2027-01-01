// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::{Result, guest::*, quarantine::*, reveal::Apartment, store::native::*};
use kleno_domain::*;
use std::{fs, io::Write};
use windows::{
    Win32::{
        System::{Com::*, TaskScheduler::*},
        UI::Shell::*,
    },
    core::{BSTR, HSTRING, Interface, VARIANT},
};
use winreg::{RegKey, RegValue, enums::*};
fn rollback(id: &CandidateId) -> RollbackPlan {
    RollbackPlan::issue(ScanGeneration(1), PlanVersion(2), vec![id.clone()], |_| {
        true
    })
    .unwrap()
}
#[test]
#[ignore = "disposable standard-user guest only"]
fn guest_startup_run_and_link() -> Result<()> {
    diagnose(run_and_link_case)
}
fn run_and_link_case(stage: &mut &'static str) -> Result<()> {
    let root = sandbox()?;
    let target = root.join("inert.exe");
    fs::write(&target, b"inert")?;
    let f = proof(&target)?;
    *stage = "runkey";
    let name = format!("Guest-{}", random()?);
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey_with_flags(run::KEY, KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY)?
        .0;
    assert!(
        key.get_raw_value(&name)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    );
    let raw = RegValue {
        vtype: REG_SZ,
        bytes: format!("\"{}\"\0", text(&target)?)
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect(),
    };
    key.set_raw_value(&name, &raw)?;
    let a = ActionKind::StartupRunToggle;
    *stage = "runbackup";
    let b = Backups::initialize(&permit(a)?, Some(&root))?;
    *stage = "rundisable";
    let id = request(a, "startup/v1/run", &target, |req| {
        run::disable(req, &b, &name, &f, &raw.bytes, 1)
    })?;
    *stage = "runverify";
    assert_eq!(b.list()?[0].id, id);
    assert!(key.get_raw_value(&name).is_err());
    key.set_value(&name, &"collision")?;
    assert!(run::restore(&permit(a)?, &b, rollback(&id), &f, |_| true).is_err());
    assert_eq!(key.get_value::<String, _>(&name)?, "collision");
    key.delete_value(&name)?;
    *stage = "runrestore";
    run::restore(&permit(a)?, &b, rollback(&id), &f, |_| true)?;
    assert_eq!(key.get_raw_value(&name)?.bytes, raw.bytes);
    let a = ActionKind::StartupLinkToggle;
    *stage = "linkvault";
    let vault = Vault::initialize(&permit(a)?, Some(&root))?;
    *stage = "linkfolder";
    let tmp = root.join("shortcut.lnk");
    let _apt = Apartment::new()?;
    let startup = guest_startup_dir()?;
    if !startup.starts_with(known(&FOLDERID_RoamingAppData)?) {
        return Err(crate::Error::Denied);
    }
    let _parents = chain(&startup)?;
    let path = startup.join(format!("{name}.lnk"));
    *stage = "linksave";
    // SAFETY: STA owns a new synthetic shortcut, saved only under this guest sandbox.
    unsafe {
        let shell: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        shell.SetPath(&HSTRING::from(text(&target)?))?;
        shell
            .cast::<IPersistFile>()?
            .Save(&HSTRING::from(text(&tmp)?), true)?;
    }
    // Exclusive creation preserves collision checks and inherits the real Startup ACL.
    let bytes = fs::read(&tmp)?;
    fs::File::create_new(&path)?.write_all(&bytes)?;
    *stage = "linkproof";
    let source = proof(&path)?;
    *stage = "linkacl";
    ntfs::private_source(&ntfs::open(text(&path)?, false, false)?)?;
    *stage = "linktarget";
    {
        let _target = crate::reveal::pin(&f, false)?;
        link::validate_link(&path, &f)?;
    }
    *stage = "linkdisable";
    let id = request(a, "startup/v1/link", &path, |req| {
        link::disable(req, &vault, &source, &f, 1)
    })?;
    *stage = "linkverify";
    assert_eq!(vault.list()?[0].kind, Kind::StartupHold);
    assert_eq!(link_backups(&vault)?[0].id, id);
    let purge = PurgePlan::issue(ScanGeneration(1), PlanVersion(1), vec![id.clone()], |_| {
        true
    })
    .unwrap();
    assert!(
        vault
            .purge(&permit(ActionKind::QuarantinePurge)?, purge, |_| true)
            .is_err()
    );
    *stage = "linkcollision";
    fs::File::create_new(&path)?.write_all(b"collision")?;
    assert_eq!(
        link::restore(&permit(a)?, &vault, rollback(&id), &f, |_| true)?,
        [State::Conflict]
    );
    assert_eq!(fs::read(&path)?, b"collision");
    fs::remove_file(&path)?;
    *stage = "linkrestore";
    assert_eq!(
        link::restore(&permit(a)?, &vault, rollback(&id), &f, |_| true)?,
        [State::Restored]
    );
    *stage = "linkbytes";
    assert_eq!(fs::read(path)?, bytes);
    assert_eq!(fs::read(target)?, b"inert");
    Ok(())
}

#[test]
#[ignore = "disposable standard-user guest only"]
fn guest_startup_task_enabled() -> Result<()> {
    diagnose(task_case)
}
fn task_case(stage: &mut &'static str) -> Result<()> {
    let root = sandbox()?;
    let _apt = Apartment::new()?;
    let path = format!("\\KlenoCiSandbox-{}", random()?);
    let sid = sid_string()?;
    let target = root.join("inert.exe");
    fs::write(&target, b"inert")?;
    let f = proof(&target)?;
    let xml = format!(
        r#"<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Triggers><LogonTrigger><UserId>{sid}</UserId></LogonTrigger></Triggers><Principals><Principal id="Guest"><UserId>{sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals><Settings><Enabled>true</Enabled></Settings><Actions Context="Guest"><Exec><Command>{}</Command></Exec></Actions></Task>"#,
        text(&target)?.replace('&', "&amp;")
    );
    let empty = VARIANT::default();
    *stage = "register";
    // SAFETY: local guest only, unique TASK_CREATE, no update of existing tasks or execution.
    let registered = unsafe {
        task::folder()?.RegisterTask(
            &BSTR::from(path.as_str()),
            &BSTR::from(xml),
            TASK_CREATE.0,
            &VARIANT::from(BSTR::from(sid.as_str())),
            &empty,
            TASK_LOGON_INTERACTIVE_TOKEN,
            &empty,
        )?
    };
    *stage = "taskbackup";
    let a = ActionKind::StartupTaskToggle;
    let b = Backups::initialize(&permit(a)?, Some(&root))?;
    *stage = "proof";
    let expected = task::proof_staged(&path, &f, stage)?;
    *stage = "disable";
    let id = request(a, "startup/v1/task", &target, |req| {
        task::disable(req, &b, &path, &f, &expected)
    })?;
    // SAFETY: registered task and its apartment remain live throughout the read.
    assert!(!unsafe { registered.Enabled()? }.as_bool());
    *stage = "drift";
    let mut drift = b.load(&id.0)?;
    let original = drift.clone();
    drift["before"]["definition"] = serde_json::json!("changed");
    let record = b.root.join(format!("{}.bak", id.0));
    let replace = |v| {
        atomic(
            &record,
            &crate::registry_backup::native::crypt(&serde_json::to_vec(v)?, true)?,
        )
    };
    replace(&drift)?;
    assert!(task::restore(&permit(a)?, &b, rollback(&id), &f, |_| true).is_err());
    replace(&original)?;
    *stage = "restore";
    task::restore(&permit(a)?, &b, rollback(&id), &f, |_| true)?;
    // SAFETY: same guest-only task and live apartment.
    assert!(unsafe { registered.Enabled()? }.as_bool());
    Ok(())
}

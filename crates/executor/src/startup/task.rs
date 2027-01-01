// SPDX-License-Identifier: GPL-3.0-or-later
#[path = "../../../task-policy/mod.rs"]
mod policy;
use super::*;
use crate::{Error, Request, Result, permit::SessionPermit, reveal::*, store::native::*};
use kleno_domain::*;
use serde_json::{Value, json};
use windows::{
    Win32::{
        Foundation::*,
        System::{Com::*, TaskScheduler::*},
    },
    core::{BSTR, Interface, VARIANT},
};
pub(super) fn folder() -> Result<ITaskFolder> {
    // SAFETY: caller owns a live apartment. Empty variants select the local service only.
    unsafe {
        let s: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        let empty = VARIANT::default();
        s.Connect(&empty, &empty, &empty, &empty)?;
        Ok(s.GetFolder(&BSTR::from("\\"))?)
    }
}
fn get(path: &str) -> Result<IRegisteredTask> {
    if !policy::valid_path(path) {
        return Err(Error::Denied);
    }
    // SAFETY: local folder and BSTR are live until GetTask returns.
    unsafe { Ok(folder()?.GetTask(&BSTR::from(path))?) }
}
fn inspect(path: &str, f: &FileProof) -> Result<(Value, bool)> {
    inspect_staged(path, f, &mut "inspect")
}

fn inspect_staged(path: &str, f: &FileProof, stage: &mut &'static str) -> Result<(Value, bool)> {
    *stage = "proof_open";
    let task = get(path)?;
    let sid = sid_string()?;
    let user = policy::User::new(&sid).ok_or(Error::Denied)?;
    let decode = |s: &BSTR| String::from_utf16(s.as_wide()).map_err(|_| Error::Denied);
    *stage = "proof_meta";
    let mut principal = BSTR::new();
    let mut who = BSTR::new();
    let mut exe = BSTR::new();
    let mut args = BSTR::new();
    let mut dir = BSTR::new();
    let mut level = TASK_RUNLEVEL_TYPE(-1);
    let mut logon = TASK_LOGON_TYPE(-1);
    let mut hidden = VARIANT_TRUE;
    let mut enabled = VARIANT_FALSE;
    let mut count = 0;
    // SAFETY: all interfaces stay within this apartment. Each out parameter has the exact COM type.
    unsafe {
        let d = task.Definition()?;
        let p = d.Principal()?;
        p.UserId(&mut principal)?;
        p.RunLevel(&mut level)?;
        p.LogonType(&mut logon)?;
        d.Settings()?.Hidden(&mut hidden)?;
        if !decode(&task.Path()?)?.eq_ignore_ascii_case(path)
            || level != TASK_RUNLEVEL_LUA
            || logon != TASK_LOGON_INTERACTIVE_TOKEN
            || hidden.as_bool()
        {
            return Err(Error::Denied);
        }
        *stage = "proof_principal";
        if !user.matches(&decode(&principal)?) {
            return Err(Error::Denied);
        }
        *stage = "proof_trigger";
        let triggers = d.Triggers()?;
        triggers.Count(&mut count)?;
        if count != 1 {
            return Err(Error::Denied);
        }
        let trigger = triggers.get_Item(1)?;
        trigger.Enabled(&mut enabled)?;
        trigger.cast::<ILogonTrigger>()?.UserId(&mut who)?;
        if !enabled.as_bool() || !user.matches(&decode(&who)?) {
            return Err(Error::Denied);
        }
        *stage = "proof_action";
        let actions = d.Actions()?;
        actions.Count(&mut count)?;
        if count != 1 {
            return Err(Error::Denied);
        }
        let action = actions.get_Item(1)?.cast::<IExecAction>()?;
        action.Path(&mut exe)?;
        action.Arguments(&mut args)?;
        action.WorkingDirectory(&mut dir)?;
        let exe = decode(&exe)?;
        let expected = text(&f.final_path)?;
        if !exe.eq_ignore_ascii_case(expected) || !args.is_empty() || !dir.is_empty() {
            return Err(Error::Denied);
        }
        // A case-sensitive directory can contain two distinct files with these spellings.
        if exe != expected {
            link::validate_target(&exe, f)?;
        }
        *stage = "proof_acl";
        let acl = decode(&task.GetSecurityDescriptor(5)?)?;
        if let Err(reason) = user.verify_acl(path, &acl) {
            *stage = reason;
            return Err(Error::Denied);
        }
        *stage = "proof_xml";
        let definition = policy::definition(&decode(&task.Xml()?)?).ok_or(Error::Denied)?;
        *stage = "proof_state";
        Ok((
            json!({"path":path,"acl":acl,"definition":definition}),
            task.Enabled()?.as_bool(),
        ))
    }
}
fn set(path: &str, value: bool) -> Result<()> {
    let t = get(path)?;
    // SAFETY: IRegisteredTask remains in its creating apartment. No task execution or registration.
    unsafe { t.SetEnabled(if value { VARIANT_TRUE } else { VARIANT_FALSE })? }
    Ok(())
}
pub fn proof(path: &str, f: &FileProof) -> Result<Value> {
    proof_staged(path, f, &mut "proof")
}
pub(super) fn proof_staged(path: &str, f: &FileProof, stage: &mut &'static str) -> Result<Value> {
    *stage = "proof_pin";
    let _pins = pin(f, false)?;
    let _apt = Apartment::new()?;
    let (v, on) = inspect_staged(path, f, stage)?;
    if !on {
        return Err(Error::Conflict);
    }
    Ok(v)
}
pub(super) fn disabled(before: &Value, f: &FileProof) -> Result<String> {
    let path = before["path"].as_str().ok_or(Error::Conflict)?;
    let _pins = pin(f, false)?;
    let _apt = Apartment::new()?;
    if inspect(path, f)? != (before.clone(), false) {
        return Err(Error::Conflict);
    }
    Ok(path.into())
}
pub fn disable(
    req: &Request,
    b: &Backups,
    path: &str,
    f: &FileProof,
    expected: &Value,
) -> Result<CandidateId> {
    req.permit.check(ActionKind::StartupTaskToggle)?;
    req.check(Reversibility::RegistryBackup)?;
    let _lock = lock(&b.root)?;
    let _pins = pin(f, false)?;
    let _apt = Apartment::new()?;
    let id = random()?;
    conditional(
        &(expected.clone(), true),
        || inspect(path, f),
        || b.save(&id, StartupProofKind::Task, expected, f),
        || set(path, false),
        &(expected.clone(), false),
    )?;
    b.mark(&id, "applied")?;
    Ok(CandidateId(id))
}
pub fn restore(
    p: &SessionPermit,
    b: &Backups,
    plan: RollbackPlan,
    f: &FileProof,
    live: impl FnOnce(&FileProof) -> bool,
) -> Result<()> {
    p.check(ActionKind::StartupTaskToggle)?;
    let _lock = lock(&b.root)?;
    let _pins = pin(f, false)?;
    let _apt = Apartment::new()?;
    let v = b.rollback(&plan, StartupProofKind::Task, f)?;
    let id = &plan.ids()[0].0;
    let before = &v["before"];
    let path = before["path"].as_str().ok_or(Error::Denied)?;
    if !live(f) {
        return Err(Error::Denied);
    }
    conditional(
        &(before.clone(), false),
        || inspect(path, f),
        || b.mark(id, "restoring"),
        || set(path, true),
        &(before.clone(), true),
    )?;
    b.mark(id, "restored")
}

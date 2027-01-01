// SPDX-License-Identifier: GPL-3.0-or-later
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
    if !path.starts_with('\\')
        || path.contains(['\0', '/'])
        || path.to_lowercase().starts_with("\\microsoft\\")
        || path[1..]
            .split('\\')
            .any(|s| s.is_empty() || s == ".." || s == ".")
    {
        return Err(Error::Denied);
    }
    // SAFETY: local folder and BSTR are live until GetTask returns.
    unsafe { Ok(folder()?.GetTask(&BSTR::from(path))?) }
}
fn current_user(user: &BSTR, sid: &str) -> Result<bool> {
    use windows::{
        Win32::Security::*,
        core::{HSTRING, PWSTR},
    };
    let name = user.to_string();
    if name == sid {
        return Ok(true);
    }
    if name.is_empty() || name.contains('\0') || name.starts_with("S-") {
        return Ok(false);
    }
    let mut buf = [0usize; 16];
    let mut size = size_of_val(&buf) as u32;
    let mut domain = [0u16; 256];
    let mut n = domain.len() as u32;
    let mut kind = SID_NAME_USE::default();
    // SAFETY: aligned SID and domain buffers live through the local lookup, sizes checked by Win32.
    unsafe {
        LookupAccountNameW(
            None,
            &HSTRING::from(name),
            PSID(buf.as_mut_ptr().cast()),
            &mut size,
            PWSTR(domain.as_mut_ptr()),
            &mut n,
            &mut kind,
        )?;
    }
    Ok(kind == SidTypeUser
        && buf
            .iter()
            .flat_map(|w| w.to_ne_bytes())
            .take(size as usize)
            .eq(crate::elevated_gate::account()?.0))
}
fn inspect(path: &str, f: &FileProof) -> Result<(Value, bool)> {
    let task = get(path)?;
    let sid = sid_string()?;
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
        if task.Path()? != path
            || level != TASK_RUNLEVEL_LUA
            || logon != TASK_LOGON_INTERACTIVE_TOKEN
            || hidden != VARIANT_FALSE
            || !current_user(&principal, &sid)?
        {
            return Err(Error::Denied);
        }
        let triggers = d.Triggers()?;
        triggers.Count(&mut count)?;
        if count != 1 {
            return Err(Error::Denied);
        }
        let trigger = triggers.get_Item(1)?;
        trigger.Enabled(&mut enabled)?;
        trigger.cast::<ILogonTrigger>()?.UserId(&mut who)?;
        let actions = d.Actions()?;
        actions.Count(&mut count)?;
        if count != 1 || enabled != VARIANT_TRUE || !current_user(&who, &sid)? {
            return Err(Error::Denied);
        }
        let action = actions.get_Item(1)?.cast::<IExecAction>()?;
        action.Path(&mut exe)?;
        action.Arguments(&mut args)?;
        action.WorkingDirectory(&mut dir)?;
        let acl = task.GetSecurityDescriptor(5)?.to_string();
        if exe != text(&f.final_path)?
            || !args.is_empty()
            || !dir.is_empty()
            || !acl.starts_with(&format!("O:{sid}D:"))
            || !acl.contains("(A;")
            || acl.split('(').skip(1).any(|a| !a.starts_with("A;"))
            || acl.split("(A;").skip(1).any(|ace| {
                let trustee = ace
                    .split(')')
                    .next()
                    .unwrap_or_default()
                    .rsplit(';')
                    .next()
                    .unwrap_or_default();
                trustee != sid && trustee != "SY" && trustee != "BA"
            })
        {
            return Err(Error::Denied);
        }
        let xml = task.Xml()?.to_string();
        let (head, rest) = xml.split_once("<Settings>").ok_or(Error::Denied)?;
        let (settings, tail) = rest.split_once("</Settings>").ok_or(Error::Denied)?;
        let normalized = settings
            .lines()
            .filter(|s| {
                !matches!(
                    s.trim(),
                    "<Enabled>false</Enabled>" | "<Enabled>true</Enabled>"
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        Ok((
            json!({"path":path,"acl":acl,"definition":[head,normalized,tail]}),
            task.Enabled()? == VARIANT_TRUE,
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
    let _apt = Apartment::new()?;
    let (v, on) = inspect(path, f)?;
    if !on {
        return Err(Error::Conflict);
    }
    Ok(v)
}
pub(super) fn disabled(before: &Value, f: &FileProof) -> Result<String> {
    let path = before["path"].as_str().ok_or(Error::Conflict)?;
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

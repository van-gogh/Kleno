// SPDX-License-Identifier: GPL-3.0-or-later
use super::{Rows, current_sid, native::Apartment};
use std::io;
use windows::{
    Win32::{
        Foundation::VARIANT_BOOL,
        Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash},
        System::{Com::*, TaskScheduler::*},
    },
    core::{BSTR, Interface, VARIANT},
};

#[derive(Default)]
pub struct TaskProof {
    pub path: String,
    pub enabled: Option<bool>,
    pub principal: String,
    pub run_level: i32,
    pub logon_type: i32,
    pub hidden: bool,
    pub triggers: Vec<(i32, String, bool)>,
    pub actions: Vec<(i32, String, String, String)>,
    pub owner_dacl: String,
    pub xml: String,
    pub digest: Option<[u8; 32]>,
}

fn digest(xml: &str) -> Option<[u8; 32]> {
    // Only the task Settings flag may change. Never strip a trigger's Enabled.
    let (before, settings) = xml.split_once("<Settings>")?;
    let (settings, after) = settings.split_once("</Settings>")?;
    if after.contains("<Settings>")
        || settings.matches("<Enabled>").count() > 1
        || xml.contains("<!--")
        || xml.contains("<![CDATA[")
    {
        return None;
    }
    let settings = settings
        .replace("<Enabled>true</Enabled>", "")
        .replace("<Enabled>false</Enabled>", "");
    if settings.contains("<Enabled>") {
        return None;
    }
    let normalized = format!("{before}<Settings>{settings}</Settings>{after}");
    let mut hash = [0; 32];
    // SAFETY: The system SHA-256 pseudo-handle borrows input and exact-size output synchronously.
    unsafe {
        BCryptHash(
            BCRYPT_SHA256_ALG_HANDLE,
            None,
            normalized.as_bytes(),
            &mut hash,
        )
    }
    .ok()
    .ok()?;
    Some(hash)
}

fn owned(sddl: &str, sid: &str) -> bool {
    let Some(dacl) = sddl.strip_prefix(&format!("O:{sid}D:")) else {
        return false;
    };
    let Some((flags, aces)) = dacl.split_once('(') else {
        return false;
    };
    if flags.contains("NO_ACCESS_CONTROL") || !aces.ends_with(')') {
        return false;
    }
    let mut owner = false;
    for ace in aces[..aces.len() - 1].split(")(") {
        let parts: Vec<_> = ace.split(';').collect();
        let ["A", flags, rights, "", "", who] = parts.as_slice() else {
            return false;
        };
        if *who == sid {
            owner |= !flags.contains("IO") && matches!(*rights, "FA" | "GA" | "0x1f01ff");
        } else if !matches!(*who, "SY" | "BA") {
            return false;
        }
    }
    owner
}

impl TaskProof {
    pub fn is_user_logon(&self, sid: &str) -> bool {
        sid.starts_with("S-1-5-21-")
            && self.path.starts_with('\\')
            && !self.path.starts_with(r"\\")
            && !self.path.to_lowercase().starts_with(r"\microsoft\")
            && self.enabled.is_some()
            && !self.hidden
            && self.principal == sid
            && self.run_level == TASK_RUNLEVEL_LUA.0
            && self.logon_type == TASK_LOGON_INTERACTIVE_TOKEN.0
            && matches!(self.triggers.as_slice(),[(kind,user,true)] if *kind==TASK_TRIGGER_LOGON.0 && user==sid)
            && matches!(self.actions.as_slice(),[(kind,path,args,dir)] if *kind==TASK_ACTION_EXEC.0 && !path.is_empty() && args.is_empty() && (dir.is_empty()||path.rsplit_once('\\').is_some_and(|(p,_)|p.eq_ignore_ascii_case(dir))))
            && self.digest.is_some()
            && owned(&self.owner_dacl, sid)
    }
}

fn text(s: BSTR) -> io::Result<String> {
    String::from_utf16(s.as_wide()).map_err(io::Error::other)
}

fn inspect(task: IRegisteredTask) -> io::Result<Option<TaskProof>> {
    // SAFETY: Owned local COM interfaces remain in their apartment. Every out-pointer
    // targets a live initialized scalar or BSTR through each synchronous getter.
    unsafe {
        let def = task.Definition()?;
        let triggers = def.Triggers()?;
        let mut count = 0;
        triggers.Count(&mut count)?;
        let mut p = TaskProof::default();
        for i in 1..=count {
            let t = triggers.get_Item(i)?;
            let mut kind = TASK_TRIGGER_TYPE2::default();
            t.Type(&mut kind)?;
            let mut user = BSTR::new();
            let mut enabled = VARIANT_BOOL::default();
            let valid = kind == TASK_TRIGGER_LOGON
                && t.Enabled(&mut enabled).is_ok()
                && t.cast::<ILogonTrigger>()
                    .and_then(|l| l.UserId(&mut user))
                    .is_ok();
            p.triggers
                .push((kind.0, text(user)?, valid && enabled.as_bool()));
        }
        if !p
            .triggers
            .iter()
            .any(|(k, _, _)| *k == TASK_TRIGGER_LOGON.0 || *k == TASK_TRIGGER_BOOT.0)
        {
            return Ok(None);
        }
        p.path = text(task.Path()?)?;
        p.enabled = task.Enabled().ok().map(|v| v.as_bool());
        let actions = def.Actions()?;
        actions.Count(&mut count)?;
        for i in 1..=count {
            let a = actions.get_Item(i)?;
            let mut kind = TASK_ACTION_TYPE::default();
            a.Type(&mut kind)?;
            let (mut path, mut args, mut dir) = (BSTR::new(), BSTR::new(), BSTR::new());
            if kind == TASK_ACTION_EXEC {
                let exec = a.cast::<IExecAction>()?;
                exec.Path(&mut path)?;
                exec.Arguments(&mut args)?;
                exec.WorkingDirectory(&mut dir)?;
            }
            p.actions
                .push((kind.0, text(path)?, text(args)?, text(dir)?));
        }
        let principal = def.Principal()?;
        let mut user = BSTR::new();
        let mut level = TASK_RUNLEVEL_TYPE::default();
        let mut logon = TASK_LOGON_TYPE::default();
        let mut hidden = VARIANT_BOOL::default();
        principal.UserId(&mut user)?;
        principal.RunLevel(&mut level)?;
        principal.LogonType(&mut logon)?;
        def.Settings()?.Hidden(&mut hidden)?;
        p.principal = text(user)?;
        p.run_level = level.0;
        p.logon_type = logon.0;
        p.hidden = hidden.as_bool();
        if let Ok(sd) = task.GetSecurityDescriptor(5) {
            p.owner_dacl = text(sd)?
        }
        p.xml = text(task.Xml()?)?;
        p.digest = digest(&p.xml);
        Ok(Some(p))
    }
}

pub fn task_proofs() -> io::Result<Vec<TaskProof>> {
    let _apt = Apartment::enter();
    let empty = VARIANT::default();
    let mut result = Vec::new();
    // SAFETY: Empty credentials select the local service. Owned references and
    // one-based variant indexes never leave this apartment.
    unsafe {
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        service.Connect(&empty, &empty, &empty, &empty)?;
        let mut pending = vec![service.GetFolder(&BSTR::from("\\"))?];
        while let Some(folder) = pending.pop() {
            if let Ok(children) = folder.GetFolders(0) {
                for i in 1..=children.Count().unwrap_or(0) {
                    if let Ok(child) = children.get_Item(&VARIANT::from(i)) {
                        pending.push(child)
                    }
                }
            }
            if let Ok(tasks) = folder.GetTasks(TASK_ENUM_HIDDEN.0) {
                for i in 1..=tasks.Count().unwrap_or(0) {
                    if let Ok(task) = tasks.get_Item(&VARIANT::from(i))
                        && let Ok(Some(p)) = inspect(task)
                    {
                        result.push(p)
                    }
                }
            }
        }
    }
    Ok(result)
}

pub(super) fn rows(tasks: &[TaskProof], detailed: bool) -> io::Result<Rows> {
    let sid = current_sid().ok();
    Ok(tasks
        .iter()
        .map(|p| {
            let state = p
                .enabled
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown".into());
            let target = p.actions.first().map_or("", |a| a.1.as_str());
            let data = if detailed {
                let user = sid.as_ref().is_some_and(|id| p.is_user_logon(id));
                format!("{state}\t{user}\t{target}")
            } else {
                format!("{state}\t{target}")
            };
            (p.path.clone(), data)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_settings_enabled_is_ignored() {
        let a = "<Enabled>true</Enabled><Settings><Enabled>true</Enabled></Settings>";
        let b = a.replace("<Settings><Enabled>true", "<Settings><Enabled>false");
        assert!(digest(a).is_some());
        assert_eq!(digest(a), digest(&b));
        assert_ne!(digest(a), digest(&b.replace("true", "false")));
    }
    #[test]
    fn only_one_low_interactive_login_and_owned_acl() {
        let sid = "S-1-5-21-1-2-3-1001";
        let mut p = TaskProof {
            path: r"\Acme".into(),
            enabled: Some(true),
            principal: sid.into(),
            logon_type: TASK_LOGON_INTERACTIVE_TOKEN.0,
            triggers: vec![(TASK_TRIGGER_LOGON.0, sid.into(), true)],
            actions: vec![(0, r"C:\Acme.exe".into(), String::new(), String::new())],
            owner_dacl: format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)"),
            digest: Some([1; 32]),
            ..Default::default()
        };
        assert!(p.is_user_logon(sid));
        p.run_level = 1;
        assert!(!p.is_user_logon(sid));
        p.run_level = 0;
        p.actions.push(p.actions[0].clone());
        assert!(!p.is_user_logon(sid));
        p.actions.pop();
        p.owner_dacl.push_str("(A;;FA;;;WD)");
        assert!(!p.is_user_logon(sid));
    }
}

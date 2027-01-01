// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{Error, Result, gate};
use kleno_domain::{ConfirmedPlan, ModuleKind, Reversibility};

/// No command line payload, IPC, WebView or user-scoped work in this branch.
pub fn authorize(plan: &ConfirmedPlan) -> Result<()> {
    gate()?;
    if plan.items().is_empty()
        || !plan.items().iter().all(|i| {
            i.selected
                && i.can_plan()
                && i.requires_admin
                && i.module == ModuleKind::Clean
                && i.rule_version == "clean/v1/temp"
                && i.reversibility == Reversibility::Quarantine
        })
    {
        return Err(Error::Denied);
    }
    Ok(())
}

pub fn native_machine(
    req: &crate::Request,
    expected_sid: &[u8],
    ticket: &crate::quarantine::Ticket,
) -> Result<()> {
    authorize(req.plan)?;
    #[cfg(all(windows, feature = "full-write"))]
    {
        let (sid, elevated) = account()?;
        if !same_admin(expected_sid, &sid, elevated) {
            return Err(Error::Denied);
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetWindowsDirectoryW(buf: *mut u16, len: u32) -> u32;
        }
        let mut buf = [0; 260];
        // SAFETY: the synchronous API writes only within this live UTF-16 slice.
        let n = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 || n >= buf.len() {
            return Err(Error::Denied);
        }
        let root = format!("{}\\Temp\\", String::from_utf16_lossy(&buf[..n]));
        let name = ticket.original.strip_prefix(&root).ok_or(Error::Denied)?;
        if name.contains(['\\', '/', ':']) || !name.ends_with(".tmp") {
            return Err(Error::Denied);
        }
        if req.check(Reversibility::Quarantine)? != ticket.original {
            return Err(Error::Conflict);
        }
        crate::quarantine::pinned(ticket, crate::quarantine::Action::Isolate, None)
    }
    #[cfg(not(all(windows, feature = "full-write")))]
    {
        let _ = (expected_sid, ticket);
        Err(Error::ReadOnlyHostBlocked)
    }
}

#[cfg(any(test, all(windows, feature = "full-write")))]
fn same_admin(expected: &[u8], actual: &[u8], admin: bool) -> bool {
    admin && !expected.is_empty() && expected == actual
}

#[cfg(all(windows, feature = "full-write"))]
pub(crate) fn account() -> Result<(Vec<u8>, bool)> {
    use std::mem::size_of_val;
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows::Win32::{Foundation::HANDLE, Security::*, System::Threading::*};
    let mut token = HANDLE::default();
    let mut elevation = TOKEN_ELEVATION::default();
    let mut len = 0;
    let mut data = [0usize; 128];
    // SAFETY: own the returned token through both synchronous queries. Aligned stack
    // storage outlives TOKEN_USER and the embedded SID, copied before returning.
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let _owner = OwnedHandle::from_raw_handle(token.0);
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            size_of_val(&elevation) as _,
            &mut len,
        )?;
        GetTokenInformation(
            token,
            TokenUser,
            Some(data.as_mut_ptr().cast()),
            size_of_val(&data) as _,
            &mut len,
        )?;
        let sid = (*data.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        if !IsValidSid(sid).as_bool() {
            return Err(Error::Denied);
        }
        Ok((
            std::slice::from_raw_parts(sid.0.cast(), GetLengthSid(sid) as usize).to_vec(),
            elevation.TokenIsElevated != 0,
        ))
    }
}

#[test]
fn account_and_elevation_required() {
    assert!(same_admin(&[1], &[1], true));
    assert!(!same_admin(&[1], &[2], true));
    assert!(!same_admin(&[1], &[1], false));
}

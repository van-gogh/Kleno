// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{Error, Result, gate};
pub fn authorize(_: &kleno_domain::ConfirmedPlan) -> Result<()> {
    gate()?;
    Err(Error::Denied)
}
#[cfg(test)]
pub fn native_machine(_: &crate::Request, _: &[u8], _: &crate::quarantine::Ticket) -> Result<()> {
    gate()?;
    Err(Error::Denied)
}
#[cfg(all(windows, feature = "full-write"))]
pub fn account() -> Result<(Vec<u8>, bool)> {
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
        let mut kind = TOKEN_ELEVATION_TYPE::default();
        GetTokenInformation(
            token,
            TokenElevationType,
            Some((&raw mut kind).cast()),
            size_of_val(&kind) as _,
            &mut len,
        )?;
        let mut admins = [0usize; 16];
        let mut bytes = size_of_val(&admins) as u32;
        let group = PSID(admins.as_mut_ptr().cast());
        CreateWellKnownSid(WinBuiltinAdministratorsSid, None, group, &mut bytes)?;
        let mut member = windows::Win32::Foundation::BOOL::default();
        CheckTokenMembership(None, group, &mut member)?;
        let sid = (*data.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        if !IsValidSid(sid).as_bool() {
            return Err(Error::Denied);
        }
        Ok((
            std::slice::from_raw_parts(sid.0.cast(), GetLengthSid(sid) as usize).to_vec(),
            elevation.TokenIsElevated != 0 || kind != TokenElevationTypeDefault || member.as_bool(),
        ))
    }
}

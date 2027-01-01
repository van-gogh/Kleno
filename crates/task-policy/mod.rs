// SPDX-License-Identifier: GPL-3.0-or-later
// Shared Windows-only evidence checks. Neither consumer depends on the other crate.
use windows::{
    Win32::{
        Foundation::{HLOCAL, LocalFree},
        Security::{Authorization::*, *},
        Storage::FileSystem::*,
        System::SystemServices::ACCESS_ALLOWED_ACE_TYPE,
    },
    core::{HSTRING, PWSTR},
};

mod xml;
pub(super) use xml::definition;
#[cfg(test)]
mod tests;

pub(super) fn valid_path(path: &str) -> bool {
    path.starts_with('\\')
        && !path.contains(['\0', '/'])
        && !path.to_ascii_lowercase().starts_with("\\microsoft\\")
        && path[1..].split('\\').all(|s| !matches!(s, "" | "." | ".."))
}

pub(super) struct User<'a> {
    sid: PSID,
    text: &'a str,
}

impl Drop for User<'_> {
    fn drop(&mut self) {
        // SAFETY: ConvertStringSidToSidW returned this uniquely owned local allocation.
        unsafe {
            let _ = LocalFree(HLOCAL(self.sid.0));
        }
    }
}

impl<'a> User<'a> {
    pub(super) fn new(text: &'a str) -> Option<Self> {
        if !text.starts_with("S-1-5-21-") || text.contains('\0') {
            return None;
        }
        let mut sid = PSID::default();
        // SAFETY: the input is terminated and the output allocation is owned until Drop.
        unsafe { ConvertStringSidToSidW(&HSTRING::from(text), &mut sid).ok()? };
        Some(Self { sid, text })
    }

    pub(super) fn matches(&self, name: &str) -> bool {
        if name.eq_ignore_ascii_case(self.text) {
            return true;
        }
        if name.is_empty()
            || name.contains(['\0', '/'])
            || name.starts_with('\\')
            || name.matches('\\').count() > 1
            || name.to_ascii_uppercase().starts_with("S-1-")
        {
            return false;
        }
        let mut data = [0usize; 20];
        let sid = PSID(data.as_mut_ptr().cast());
        let mut size = size_of_val(&data) as u32;
        let mut domain = [0u16; 256];
        let mut n = domain.len() as u32;
        let mut kind = SID_NAME_USE::default();
        // SAFETY: both sized buffers remain live and the SID is read only on success.
        unsafe {
            LookupAccountNameW(
                None,
                &HSTRING::from(name),
                sid,
                &mut size,
                PWSTR(domain.as_mut_ptr()),
                &mut n,
                &mut kind,
            )
            .is_ok()
                && kind == SidTypeUser
                && EqualSid(self.sid, sid).is_ok()
        }
    }

    // Typed failures carry a fixed diagnostic stage, never the task SID or SDDL.
    pub(super) fn verify_acl(&self, path: &str, sddl: &str) -> Result<(), &'static str> {
        if !valid_path(path) || sddl.contains('\0') {
            return Err("proof_acl_parse");
        }
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: Win32 returns a self-relative descriptor. Keep its single allocation
        // alive for all pointer reads and free it even when policy checks reject it.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .is_err()
            {
                return Err("proof_acl_parse");
            }
            let accepted = self.validate(sd, !path[1..].contains('\\'));
            let _ = LocalFree(HLOCAL(sd.0));
            accepted
        }
    }

    // SAFETY: sd must be a live descriptor returned by the Windows SDDL parser.
    unsafe fn validate(&self, sd: PSECURITY_DESCRIPTOR, root: bool) -> Result<(), &'static str> {
        let mut owner = PSID::default();
        let mut present = Default::default();
        let mut defaulted = Default::default();
        let mut acl = std::ptr::null_mut();
        let mut rights = 0;
        let mapping = GENERIC_MAPPING {
            GenericRead: FILE_GENERIC_READ.0,
            GenericWrite: FILE_GENERIC_WRITE.0,
            GenericExecute: FILE_GENERIC_EXECUTE.0,
            GenericAll: FILE_ALL_ACCESS.0,
        };
        // SAFETY: owner, DACL and ACEs borrow sd. Validate ACL and record bounds
        // before accessing the variable-length SID of each standard allow ACE.
        unsafe {
            let trusted = |sid| {
                IsWellKnownSid(sid, WinLocalSystemSid).as_bool()
                    || IsWellKnownSid(sid, WinBuiltinAdministratorsSid).as_bool()
            };
            if GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted).is_err()
                || owner.0.is_null()
                || !IsValidSid(owner).as_bool()
                || !(EqualSid(self.sid, owner).is_ok() || root && trusted(owner))
            {
                return Err("proof_acl_owner");
            }
            if GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted).is_err()
                || !present.as_bool()
                || acl.is_null()
                || !IsValidAcl(acl).as_bool()
                || (*acl).AceCount == 0
            {
                return Err("proof_acl_empty");
            }
            for i in 0..(*acl).AceCount {
                let mut ptr = std::ptr::null_mut();
                if GetAce(acl, i.into(), &mut ptr).is_err() || ptr.is_null() {
                    return Err("proof_acl_ace");
                }
                let h = &*ptr.cast::<ACE_HEADER>();
                let start = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
                let size = usize::from(h.AceSize);
                if u32::from(h.AceType) != ACCESS_ALLOWED_ACE_TYPE || size < start + 8 {
                    return Err("proof_acl_ace");
                }
                let ace = ptr.cast::<ACCESS_ALLOWED_ACE>();
                let sid = PSID((&raw mut (*ace).SidStart).cast());
                let count = usize::from(*sid.0.cast::<u8>().add(1));
                if size != start + 8 + 4 * count || !IsValidSid(sid).as_bool() {
                    return Err("proof_acl_ace");
                }
                let flags = u32::from(h.AceFlags);
                let mut mask = (*ace).Mask;
                MapGenericMask(&mut mask, &mapping);
                if EqualSid(self.sid, sid).is_ok() {
                    if flags & INHERIT_ONLY_ACE.0 == 0 {
                        rights |= mask;
                    }
                } else if !trusted(sid) {
                    // A positive read/execute mask also rejects unmapped, ownership,
                    // deletion and ACL-changing rights, even on inherit-only ACEs.
                    let read_only = FILE_GENERIC_READ.0 | FILE_GENERIC_EXECUTE.0;
                    if flags & INHERITED_ACE.0 == 0 || mask == 0 || mask & !read_only != 0 {
                        return Err("proof_acl_access");
                    }
                    if !reader(sid, count) {
                        return Err("proof_acl_trustee");
                    }
                }
            }
        }
        let required = FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0;
        (rights & required == required)
            .then_some(())
            .ok_or("proof_acl_user")
    }
}

// SAFETY: sid must have been validated, with exactly count subauthorities.
unsafe fn reader(sid: PSID, count: usize) -> bool {
    // SAFETY: all pointers borrow the live SID, indexes are guarded by its count.
    unsafe {
        [
            WinAuthenticatedUserSid,
            WinBuiltinUsersSid,
            WinLocalServiceSid,
            WinNetworkServiceSid,
        ]
        .into_iter()
        .any(|kind| IsWellKnownSid(sid, kind).as_bool())
            || (count == 6 || count == 2 && *GetSidSubAuthority(sid, 1) == 0)
                && *GetSidIdentifierAuthority(sid) == SECURITY_NT_AUTHORITY
                && *GetSidSubAuthority(sid, 0) == 80
    }
}

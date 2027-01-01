// SPDX-License-Identifier: GPL-3.0-or-later
use super::{Error, File, Result, handle};
use windows::Win32::{
    Foundation::BOOL, Security::*, Storage::FileSystem::FILE_ALL_ACCESS,
    System::SystemServices::ACCESS_ALLOWED_ACE_TYPE,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Policy {
    Directory,
    StoreFile,
    Source,
}

pub(crate) fn private(file: &File) -> Result<()> {
    check(
        file,
        if file.metadata()?.is_dir() {
            Policy::Directory
        } else {
            Policy::StoreFile
        },
    )
}

// Same-volume moves retain the original ACL. Use this policy for the payload only,
// including replay and restore, never for the vault, its metadata or its journal.
pub(crate) fn private_source(file: &File) -> Result<()> {
    if file.metadata()?.is_dir() {
        return Err(Error::Denied);
    }
    check(file, Policy::Source)
}

fn check(file: &File, policy: Policy) -> Result<()> {
    let (sid, _) = crate::elevated_gate::account()?;
    let mut buf = [0usize; 1024];
    let sd = PSECURITY_DESCRIPTOR(buf.as_mut_ptr().cast());
    let mut len = 0;
    // SAFETY: the handle and aligned buffer remain live through the descriptor check.
    unsafe {
        GetKernelObjectSecurity(
            handle(file),
            (OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION).0,
            sd,
            size_of_val(&buf) as _,
            &mut len,
        )?;
        validate(sd, PSID(sid.as_ptr().cast_mut().cast()), policy)
    }
}

// SAFETY: caller supplies a valid self-relative descriptor and token SID for this call.
unsafe fn validate(sd: PSECURITY_DESCRIPTOR, user: PSID, policy: Policy) -> Result<()> {
    let mut owner = PSID::default();
    let mut present = BOOL::default();
    let mut defaulted = BOOL::default();
    let mut acl = std::ptr::null_mut();
    // SAFETY: owner, ACL and ACE pointers borrow the live descriptor. Only inspect
    // standard allow ACEs after checking their type, bounds and embedded SID size.
    unsafe {
        GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted)?;
        if owner.0.is_null() || EqualSid(owner, user).is_err() {
            return Err(Error::Denied);
        }
        GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted)?;
        if !present.as_bool() || acl.is_null() || !IsValidAcl(acl).as_bool() {
            return Err(Error::Denied);
        }
        let count = (*acl).AceCount;
        // A replaced store file can have both explicit and inherited owner ACEs.
        // Each must independently satisfy the same owner, flags and access checks.
        if count == 0 || (policy == Policy::Directory && count != 1) {
            return Err(Error::Denied);
        }
        if policy == Policy::Directory {
            let mut control = 0;
            let mut rev = 0;
            GetSecurityDescriptorControl(sd, &mut control, &mut rev)?;
            if control & SE_DACL_PROTECTED.0 == 0 {
                return Err(Error::Denied);
            }
        }
        for index in 0..count {
            let mut ace = std::ptr::null_mut();
            GetAce(acl, index.into(), &mut ace)?;
            let header = &*ace.cast::<ACE_HEADER>();
            let size = usize::from(header.AceSize);
            let start = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
            if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE || size < start + 8 {
                return Err(Error::Denied);
            }
            let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
            let sid = PSID((&raw mut (*allowed).SidStart).cast());
            if start + 8 + 4 * usize::from(*sid.0.cast::<u8>().add(1)) != size
                || !IsValidSid(sid).as_bool()
            {
                return Err(Error::Denied);
            }
            let own = EqualSid(user, sid).is_ok();
            let ok = match policy {
                Policy::Source => {
                    own || IsWellKnownSid(sid, WinLocalSystemSid).as_bool()
                        || IsWellKnownSid(sid, WinBuiltinAdministratorsSid).as_bool()
                }
                Policy::Directory => {
                    own && header.AceFlags == 3 && (*allowed).Mask == FILE_ALL_ACCESS.0
                }
                Policy::StoreFile => {
                    own && matches!(header.AceFlags, 0 | 16) && (*allowed).Mask == FILE_ALL_ACCESS.0
                }
            };
            if !ok {
                return Err(Error::Denied);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::{
        Win32::{
            Foundation::{HLOCAL, LocalFree},
            Security::Authorization::*,
        },
        core::HSTRING,
    };

    fn accepts(sddl: &str, policy: Policy) -> bool {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // Synthetic S-1-5-21-1-2-3-1001. No file or account is modified.
        let mut user = [0x501u32, 0x05000000, 21, 1, 2, 3, 1001];
        // SAFETY: the aligned SID and system-allocated descriptor stay live until validation ends.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .unwrap();
            let result = validate(sd, PSID(user.as_mut_ptr().cast()), policy);
            let _ = LocalFree(HLOCAL(sd.0));
            result.is_ok()
        }
    }

    const USER: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn inherited_profile_acl_is_only_for_payloads() {
        let acl = format!("O:{USER}D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;{USER})");
        assert!(accepts(&acl, Policy::Source));
        assert!(!accepts(&acl, Policy::Directory));
        assert!(!accepts(&acl, Policy::StoreFile));
        assert!(accepts(
            &format!("O:{USER}D:(A;ID;FA;;;{USER})"),
            Policy::StoreFile
        ));
    }

    #[test]
    fn store_file_accepts_only_full_control_owner_aces_after_replacement() {
        let explicit = format!("O:{USER}D:(A;;FA;;;{USER})");
        assert!(accepts(
            &format!("{explicit}(A;ID;FA;;;{USER})"),
            Policy::StoreFile
        ));
        for who in ["SY", "BA", "WD", "BU", "AU", "S-1-5-21-1-2-3-1002"] {
            let mixed = format!("{explicit}(A;ID;FA;;;{who})");
            assert!(!accepts(&mixed, Policy::StoreFile));
        }
        for acl in [
            format!("O:{USER}D:"),
            format!("{explicit}(A;ID;FR;;;{USER})"),
            format!("{explicit}(A;OI;FA;;;{USER})"),
            format!("{explicit}(D;;FW;;;{USER})"),
        ] {
            assert!(!accepts(&acl, Policy::StoreFile));
        }
    }

    #[test]
    fn reject_untrusted_trustees_wrong_owner_denials_and_empty_acls() {
        for who in ["WD", "BU", "AU", "S-1-5-21-1-2-3-1002"] {
            let acl = format!("O:{USER}D:(A;;FA;;;{USER})(A;;FR;;;{who})(A;;FA;;;SY)");
            assert!(!accepts(&acl, Policy::Source));
        }
        for acl in [
            format!("O:SYD:(A;;FA;;;{USER})"),
            format!("O:{USER}D:(D;;FW;;;BA)(A;;FA;;;{USER})"),
            format!("O:{USER}D:"),
            format!("O:{USER}"),
        ] {
            assert!(!accepts(&acl, Policy::Source));
        }
    }

    #[test]
    fn vault_requires_one_protected_inheritable_full_access_ace() {
        assert!(accepts(
            &format!("O:{USER}D:P(A;OICI;FA;;;{USER})"),
            Policy::Directory
        ));
        for acl in [
            format!("O:{USER}D:(A;OICI;FA;;;{USER})"),
            format!("O:{USER}D:P(A;OI;FA;;;{USER})"),
            format!("O:{USER}D:P(A;OICI;FR;;;{USER})"),
            format!("O:{USER}D:P(A;OICI;FA;;;{USER})(A;OICI;FA;;;SY)"),
            format!("O:{USER}D:P(A;OICI;FA;;;{USER})(A;OICI;FA;;;{USER})"),
        ] {
            assert!(!accepts(&acl, Policy::Directory));
        }
    }
}

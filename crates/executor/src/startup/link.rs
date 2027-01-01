// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{
    Error, Request, Result, permit::SessionPermit, quarantine::*, reveal::*, store::native::*,
};
use kleno_domain::*;
use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};
use windows::Win32::Storage::FileSystem::*;
use windows::{
    Win32::{System::Com::*, UI::Shell::*},
    core::{HSTRING, Interface},
};
pub fn disable(
    req: &Request,
    v: &Vault,
    link: &FileProof,
    f: &FileProof,
    batch: u128,
) -> Result<CandidateId> {
    req.permit.check(ActionKind::StartupLinkToggle)?;
    let path = &link.final_path;
    if path.parent() != Some(&known(&FOLDERID_Startup)?)
        || path
            .extension()
            .is_none_or(|e| !e.eq_ignore_ascii_case("lnk"))
    {
        return Err(Error::Denied);
    }
    let item = req
        .plan
        .items()
        .iter()
        .find(|i| i.id == *req.id)
        .ok_or(Error::Denied)?;
    if req.check(item.reversibility)? != text(path)? {
        return Err(Error::Conflict);
    }
    let _target = pin(f, false)?;
    validate_link(path, f)?;
    v.insert(req, link, batch, 14, super::target(f)?)
}
pub(super) fn validate_link(path: &std::path::Path, f: &FileProof) -> Result<()> {
    let _apt = Apartment::new()?;
    let mut raw = vec![0u16; 32768];
    let mut args = vec![0u16; 32768];
    let mut dir = vec![0u16; 32768];
    // SAFETY: local STA owns the interfaces and writable buffers. Never call Resolve.
    unsafe {
        let shell: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        shell
            .cast::<IPersistFile>()?
            .Load(&HSTRING::from(text(path)?), STGM_READ)?;
        let flags = shell.cast::<IShellLinkDataList>()?.GetFlags()?;
        if flags
            & (SLDF_RUNAS_USER.0
                | SLDF_HAS_DARWINID.0
                | SLDF_HAS_EXP_SZ.0
                | SLDF_ALLOW_LINK_TO_LINK.0) as u32
            != 0
        {
            return Err(Error::Denied);
        }
        shell.GetPath(&mut raw, std::ptr::null_mut(), SLGP_RAWPATH.0 as _)?;
        shell.GetArguments(&mut args)?;
        shell.GetWorkingDirectory(&mut dir)?;
    }
    if args[0] != 0 || dir[0] != 0 {
        return Err(Error::Denied);
    }
    let n = raw
        .iter()
        .position(|&c| c == 0)
        .filter(|&n| n < raw.len() - 1)
        .ok_or(Error::Denied)?;
    let path = String::from_utf16(&raw[..n]).map_err(|_| Error::Denied)?;
    validate_target(&path, f)
}

// Callers hold pin(f, false). Only open spellings of the pinned path,
// never an arbitrary path supplied by a link (e.g. a UNC share or ADS).
pub(super) fn validate_target(path: &str, f: &FileProof) -> Result<()> {
    let expected = text(&f.final_path)?;
    if !path.eq_ignore_ascii_case(expected) {
        let mut short = vec![0u16; 32768];
        // SAFETY: the pinned long name and bounded output buffer outlive the call.
        let n = unsafe { GetShortPathNameW(&HSTRING::from(expected), Some(&mut short)) } as usize;
        if n == 0 || n >= short.len() {
            return Err(Error::Denied);
        }
        let alias = String::from_utf16(&short[..n]).map_err(|_| Error::Denied)?;
        if !same_components(path, expected, &alias) {
            return Err(Error::Denied);
        }
    }
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)?;
    let current = ntfs::snapshot(&file)?;
    if current.reparse
        || current.cloud
        || current.links != 1
        || current.identity.volume != f.volume_serial
        || current.identity.id != f.file_id
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn same_components(path: &str, expected: &str, short: &str) -> bool {
    let mut long = expected.split('\\');
    let mut aliases = short.split('\\');
    path.split('\\').all(|part| {
        matches!((long.next(), aliases.next()), (Some(a), Some(b))
            if part.eq_ignore_ascii_case(a) || part.eq_ignore_ascii_case(b))
    }) && long.next().is_none()
        && aliases.next().is_none()
}

#[test]
fn only_long_and_short_components_of_the_pinned_path_are_allowed() {
    let accept = |s| {
        same_components(
            s,
            r"C:\Profile Name\Target File.exe",
            r"C:\PROFIL~1\TARGET~1.EXE",
        )
    };
    assert!(accept(r"c:\profil~1\TARGET FILE.exe"));
    assert!(accept(r"C:\Profile Name\Target~1.exe"));
    for bad in [
        r"\\server\share\Target File.exe",
        r"C:\PROFIL~1",
        r"C:\PROFIL~1\other.exe",
        r"C:\PROFIL~1\TARGET~1.EXE:ads",
        r"C:\PROFIL~1\TARGET~1.EXE\extra",
    ] {
        assert!(!accept(bad));
    }
}

pub fn held(e: &Entry, f: &FileProof) -> bool {
    e.state == State::Committed
        && super::target(f).is_ok_and(|t| t == e.target)
        && std::path::Path::new(e.original())
            .try_exists()
            .is_ok_and(|v| !v)
}
pub fn restore(
    p: &SessionPermit,
    v: &Vault,
    plan: RollbackPlan,
    f: &FileProof,
    live: impl Fn(&Entry) -> bool,
) -> Result<Vec<State>> {
    p.check(ActionKind::StartupLinkToggle)?;
    let _target = pin(f, false)?;
    let expected = super::target(f)?;
    let startup = known(&FOLDERID_Startup)?;
    v.history(plan.ids(), Action::Restore, Kind::StartupHold, |e| {
        e.target == expected
            && validate_link(std::path::Path::new(&e.isolated()), f).is_ok()
            && std::path::Path::new(e.original()).parent() == Some(&startup)
            && live(e)
    })
}

// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{
    Error, Request, Result, permit::SessionPermit, quarantine::*, reveal::*, store::native::*,
};
use kleno_domain::*;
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
fn validate_link(path: &std::path::Path, f: &FileProof) -> Result<()> {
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
        shell.GetPath(&mut raw, std::ptr::null_mut(), SLGP_RAWPATH.0 as _)?;
        shell.GetArguments(&mut args)?;
        shell.GetWorkingDirectory(&mut dir)?;
    }
    if !raw
        .iter()
        .copied()
        .take_while(|c| *c != 0)
        .eq(text(&f.final_path)?.encode_utf16())
        || args[0] != 0
        || dir[0] != 0
    {
        return Err(Error::Denied);
    }
    Ok(())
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

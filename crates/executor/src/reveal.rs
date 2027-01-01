// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{Error, Result, quarantine::ntfs::*, store::native::*};
use kleno_domain::*;
use std::{
    fs::{File, OpenOptions},
    os::windows::fs::OpenOptionsExt,
};
use windows::{
    Win32::{Storage::FileSystem::*, System::Com::*, UI::Shell::*},
    core::HSTRING,
};
pub(crate) fn pin(f: &FileProof, dir: bool) -> Result<Vec<File>> {
    let p = &f.final_path;
    let mut pins = chain(p.parent().ok_or(Error::Denied)?)?;
    if snapshot(pins.last().ok_or(Error::Denied)?)?.identity.id != f.parent_id {
        return Err(Error::Conflict);
    }
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags((FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS).0)
        .open(p)?;
    let s = snapshot(&file)?;
    if s.cloud
        || s.reparse
        || s.path != text(p)?
        || s.identity.volume != f.volume_serial
        || s.identity.id != f.file_id
        || file.metadata()?.is_dir() != dir
        || (!dir
            && (s.links != 1
                || s.identity.bytes != f.logical_bytes
                || s.identity.modified != f.modified_filetime))
    {
        return Err(Error::Conflict);
    }
    pins.push(file);
    Ok(pins)
}
pub(crate) struct Apartment;
impl Apartment {
    pub(crate) fn new() -> Result<Self> {
        // SAFETY: initialized on this thread and paired with drop before thread exit.
        unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()? }
        Ok(Self)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: balances a successful initialization on this thread.
        unsafe { CoUninitialize() }
    }
}
pub fn reveal(
    p: &crate::permit::SessionPermit,
    f: FileProof,
    validate: impl FnOnce(&FileProof) -> bool,
) -> Result<()> {
    p.check(ActionKind::RevealInExplorer)?;
    let path = text(&f.final_path)?.to_lowercase();
    if !validate(&f)
        || path.split('\\').any(|c| {
            matches!(
                c,
                "windows"
                    | "programdata"
                    | "windowsapps"
                    | "kleno"
                    | "credentials"
                    | ".ssh"
                    | ".git"
                    | "lxss"
                    | "wsl"
                    | "backup"
                    | "backups"
                    | "secrets"
                    | "system volume information"
            ) || c.ends_with(".vhdx")
        })
    {
        return Err(Error::Denied);
    }
    std::thread::spawn(move || {
        let _apt = Apartment::new()?;
        let _pins = pin(&f, f.attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0)?;
        let name = HSTRING::from(text(&f.final_path)?);
        // SAFETY: absolute path and parents remain pinned; Shell owns no PIDL after this call.
        unsafe {
            let pidl = ILCreateFromPathW(&name);
            if pidl.is_null() {
                return Err(Error::Denied);
            }
            let res = SHOpenFolderAndSelectItems(pidl, None, 0);
            CoTaskMemFree(Some(pidl.cast()));
            res?;
        }
        Ok(())
    })
    .join()
    .map_err(|_| Error::Denied)?
}

// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{Error, Result, quarantine::ntfs::*};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use windows::{
    Win32::{
        Foundation::*,
        Security::{Authorization::*, *},
        Storage::FileSystem::*,
        System::Com::CoTaskMemFree,
        UI::Shell::*,
    },
    core::{GUID, HSTRING, PWSTR},
};

pub(crate) fn text(p: &Path) -> Result<&str> {
    p.to_str().ok_or(Error::Denied)
}
pub(crate) fn known(id: &GUID) -> Result<PathBuf> {
    known_with_flags(id, KF_FLAG_DEFAULT)
}

#[cfg(test)]
pub(crate) fn guest_startup_dir() -> Result<PathBuf> {
    known_with_flags(&FOLDERID_Startup, KF_FLAG_CREATE)
}

fn known_with_flags(id: &GUID, flags: KNOWN_FOLDER_FLAG) -> Result<PathBuf> {
    // SAFETY: Known Folder allocates a terminated string owned until CoTaskMemFree.
    unsafe {
        let p = SHGetKnownFolderPath(id, flags, None)?;
        let s = p.to_string();
        CoTaskMemFree(Some(p.0.cast()));
        Ok(s.map_err(|_| Error::Denied)?.into())
    }
}
pub fn random() -> Result<String> {
    use windows::Win32::Security::Cryptography::*;
    let mut b = [0; 16];
    // SAFETY: system RNG fills the entire live buffer synchronously.
    unsafe {
        BCryptGenRandom(None, &mut b, BCRYPT_USE_SYSTEM_PREFERRED_RNG).ok()?;
    }
    Ok(format!("{:032x}", u128::from_le_bytes(b)))
}
pub(crate) fn sid_string() -> Result<String> {
    let (sid, elevated) = crate::elevated_gate::account()?;
    if elevated {
        return Err(Error::Denied);
    }
    let mut out = PWSTR::null();
    // SAFETY: account returned a validated, live SID; copy LocalAlloc output before freeing.
    unsafe {
        ConvertSidToStringSidW(PSID(sid.as_ptr().cast_mut().cast()), &mut out)?;
        let s = out.to_string();
        let _ = LocalFree(HLOCAL(out.0.cast()));
        s.map_err(|_| Error::Denied)
    }
}
pub(crate) fn mkdir(p: &Path) -> Result<File> {
    let name = HSTRING::from(text(p)?);
    if !p.try_exists()? {
        let sid = sid_string()?;
        let sddl = HSTRING::from(format!("O:{sid}D:P(A;OICI;FA;;;{sid})"));
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: local security descriptor is live until synchronous creation finishes.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &sddl,
                SDDL_REVISION_1,
                &mut sd,
                None,
            )?;
            let attrs = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as _,
                lpSecurityDescriptor: sd.0,
                ..Default::default()
            };
            let result = CreateDirectoryW(&name, Some(&attrs));
            let _ = LocalFree(HLOCAL(sd.0));
            result?;
        }
    }
    let f = open(text(p)?, true, true)?;
    private(&f)?;
    Ok(f)
}
pub(crate) fn chain(p: &Path) -> Result<Vec<File>> {
    let path = text(p)?;
    if path.get(1..3) != Some(":\\")
        || !path.as_bytes()[0].is_ascii_alphabetic()
        || path[3..]
            .split('\\')
            .any(|c| c.is_empty() || c.ends_with(['.', ' ']) || c.contains(['~', ':', '/', '\0']))
    {
        return Err(Error::Denied);
    }
    let root = HSTRING::from(&path[..3]);
    // SAFETY: root owns the terminated drive string for this call.
    if unsafe { GetDriveTypeW(&root) } != 3 {
        return Err(Error::Denied);
    }
    let mut files = vec![];
    let mut volume = None;
    for dir in p
        .ancestors()
        .filter(|d| d.has_root())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        let f = open(text(dir)?, true, dir == p)?;
        let id = snapshot(&f)?.identity.volume;
        if volume.replace(id).is_some_and(|v| v != id) {
            return Err(Error::Conflict);
        }
        files.push(f);
    }
    let f = files.last().ok_or(Error::Denied)?;
    let mut fs = [0; 16];
    // SAFETY: handle remains pinned and fs is a live writable slice.
    unsafe { GetVolumeInformationByHandleW(handle(f), None, None, None, None, Some(&mut fs))? }
    if !fs.starts_with(&[78, 84, 70, 83, 0]) {
        return Err(Error::Denied);
    }
    Ok(files)
}
pub(crate) fn read(p: &Path, max: u64) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(p)?;
    let s = snapshot(&file)?;
    if s.path != text(p)? || s.links != 1 || s.reparse || s.cloud || s.identity.bytes > max {
        return Err(Error::Conflict);
    }
    private(&file)?;
    let mut data = vec![];
    file.read_to_end(&mut data)?;
    Ok(data)
}
pub(crate) fn create(p: &Path, data: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(p)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    if read(p, data.len() as u64)? != data {
        return Err(Error::Conflict);
    }
    Ok(())
}
pub(crate) fn atomic(p: &Path, data: &[u8]) -> Result<()> {
    let tmp = p.with_file_name(format!("{}.tmp", random()?));
    super::transaction(
        data,
        || create(&tmp, data),
        || {
            let new = HSTRING::from(text(&tmp)?);
            let old = HSTRING::from(text(p)?);
            // SAFETY: both strings are owned through synchronous same-directory replacement.
            unsafe {
                if p.try_exists()? {
                    read(p, 16 << 20)?;
                    ReplaceFileW(&old, &new, None, REPLACE_FILE_FLAGS(0), None, None)?
                } else {
                    MoveFileW(&new, &old)?
                }
            }
            Ok(())
        },
        |published| read(if published { p } else { &tmp }, data.len() as u64),
    )
}
pub(crate) fn lock(root: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(root.join(".writer"))?;
    let s = snapshot(&f)?;
    if s.reparse || s.cloud || s.links != 1 || s.path != text(&root.join(".writer"))? {
        return Err(Error::Conflict);
    }
    private(&f)?;
    Ok(f)
}
pub(crate) fn local() -> Result<PathBuf> {
    Ok(known(&FOLDERID_LocalAppData)?.join("Kleno"))
}

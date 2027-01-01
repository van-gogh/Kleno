// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
mod acl;
pub(crate) use acl::{private, private_source};
#[cfg(test)]
mod guest;
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
};
use windows::Win32::{Foundation::HANDLE, Storage::FileSystem::*};

pub(crate) fn handle(f: &File) -> HANDLE {
    HANDLE(f.as_raw_handle())
}

pub(crate) fn snapshot(f: &File) -> Result<Snapshot> {
    let h = handle(f);
    let mut id = FILE_ID_INFO::default();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let mut buf = vec![0; 32768];
    // SAFETY: f keeps h live, fixed-size records match the requested classes;
    // the path buffer lives through the call and is bounds checked below.
    let n = unsafe {
        GetFileInformationByHandle(h, &mut info)?;
        GetFileInformationByHandleEx(
            h,
            FileIdInfo,
            (&raw mut id).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )?;
        GetFinalPathNameByHandleW(h, &mut buf, FILE_NAME_NORMALIZED)
    } as usize;
    if n == 0 || n >= buf.len() {
        return Err(Error::Denied);
    }
    let path = String::from_utf16(&buf[..n]).map_err(|_| Error::Denied)?;
    let pair = |high: u32, low: u32| (u64::from(high) << 32) | u64::from(low);
    Ok(Snapshot {
        identity: Identity {
            volume: id.VolumeSerialNumber,
            id: id.FileId.Identifier,
            bytes: pair(info.nFileSizeHigh, info.nFileSizeLow),
            modified: pair(
                info.ftLastWriteTime.dwHighDateTime,
                info.ftLastWriteTime.dwLowDateTime,
            ),
        },
        path: path.strip_prefix(r"\\?\").ok_or(Error::Denied)?.to_string(),
        links: info.nNumberOfLinks,
        cloud: info.dwFileAttributes
            & (FILE_ATTRIBUTE_OFFLINE
                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
                | FILE_ATTRIBUTE_RECALL_ON_OPEN)
                .0
            != 0,
        reparse: info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0,
    })
}

pub(crate) fn open(path: &str, dir: bool, vault: bool) -> Result<File> {
    let access = FILE_READ_ATTRIBUTES.0
        | if dir {
            if vault { READ_CONTROL.0 } else { 0 }
        } else {
            DELETE.0 | READ_CONTROL.0
        };
    let file = OpenOptions::new()
        .access_mode(access)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags((FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS).0)
        .open(path)?;
    let s = snapshot(&file)?;
    if s.reparse || s.cloud || s.path != path || file.metadata()?.is_dir() != dir {
        return Err(Error::Conflict);
    }
    Ok(file)
}

pub(super) struct Pinned {
    _parents: Vec<File>,
    file: File,
    wal: File,
}
impl Pinned {
    pub(super) fn allocated(&self) -> Result<u64> {
        let mut info = FILE_STANDARD_INFO::default();
        // SAFETY: pinned handle, writable stack record matching FileStandardInfo.
        unsafe {
            GetFileInformationByHandleEx(
                handle(&self.file),
                FileStandardInfo,
                (&raw mut info).cast(),
                size_of::<FILE_STANDARD_INFO>() as _,
            )?
        }
        info.AllocationSize.try_into().map_err(|_| Error::Denied)
    }

    pub(super) fn new(t: &Ticket, a: Action) -> Result<Self> {
        let parent = Path::new(&t.original)
            .parent()
            .and_then(Path::to_str)
            .ok_or(Error::Denied)?;
        if !t.vault.ends_with(r"\Kleno\Quarantine") || parent == t.vault {
            return Err(Error::Denied);
        }
        let mut parents = vec![];
        for (dir, expected, vault) in [
            (t.vault.as_str(), t.vault_id, true),
            (parent, t.parent_id, false),
        ] {
            if a == Action::Purge && !vault {
                continue;
            }
            if dir.get(1..3) != Some(":\\")
                || !dir.as_bytes()[0].is_ascii_alphabetic()
                || dir[3..].split('\\').any(|p| {
                    p.is_empty() || p.ends_with([' ', '.']) || p.contains([':', '/', '\0'])
                })
            {
                return Err(Error::Denied);
            }
            let mut path = dir[..3].to_owned();
            for part in std::iter::once("").chain(dir[3..].split('\\')) {
                if !part.is_empty() {
                    if !path.ends_with('\\') {
                        path.push('\\')
                    }
                    path.push_str(part)
                }
                let f = open(&path, true, vault && path == dir)?;
                check_ancestor(
                    &snapshot(&f)?,
                    &path,
                    t.expected.volume,
                    (path == dir).then_some(expected),
                )?;
                if path == dir && vault {
                    private(&f)?
                }
                parents.push(f);
            }
        }
        let leaf = Path::new(&t.original)
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or(Error::Denied)?;
        if leaf.contains([':', '/', '\\', '\0'])
            || leaf.ends_with([' ', '.'])
            || format!(r"{parent}\{leaf}") != t.original
        {
            return Err(Error::Denied);
        }
        let file = open(&t.paths(a).0, false, false)?;
        let current = snapshot(&file)?;
        if current.identity != t.expected || current.links != 1 {
            return Err(Error::Conflict);
        }
        private_source(&file)?;
        let mut fsname = [0; 16];
        // SAFETY: file remains pinned while the API fills the local name buffer.
        unsafe {
            GetVolumeInformationByHandleW(handle(&file), None, None, None, None, Some(&mut fsname))?
        }
        if !fsname.starts_with(&[78, 84, 70, 83, 0]) {
            return Err(Error::Denied);
        }
        if let Some(path) = t.paths(a).1 {
            match std::fs::symlink_metadata(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                _ => return Err(Error::Conflict),
            }
        }
        let wal = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(format!(
                "{}.{a:?}.{}.wal",
                t.isolated(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| Error::Denied)?
                    .as_nanos()
            ))?;
        Ok(Self {
            _parents: parents,
            file,
            wal,
        })
    }
}
impl Anchored for Pinned {
    fn inspect(&self) -> Result<Snapshot> {
        snapshot(&self.file)
    }
    fn vacant(&self, path: &str) -> Result<bool> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(e.into()),
        }
    }
    fn flush_record(&mut self, r: Value) -> Result<()> {
        let sealed = crate::registry_backup::native::crypt(&serde_json::to_vec(&r)?, true)?;
        writeln!(self.wal, "{}", json!(sealed))?;
        self.wal.sync_all()?;
        Ok(())
    }
    fn change(&mut self, dest: Option<&str>) -> Result<()> {
        let h = handle(&self.file);
        if let Some(path) = dest {
            let name: Vec<u16> = path.encode_utf16().collect();
            let bytes = name.len() * 2;
            if bytes > 65534 {
                return Err(Error::Denied);
            }
            let len = size_of::<FILE_RENAME_INFO>() + bytes;
            let mut buf = vec![0u64; len.div_ceil(8)];
            let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
            // SAFETY: aligned, zeroed variable record includes all UTF-16 bytes.
            // No replace flag. File and both parent chains remain pinned throughout.
            unsafe {
                (*info).FileNameLength = bytes as u32;
                std::ptr::copy_nonoverlapping(
                    name.as_ptr(),
                    (&raw mut (*info).FileName).cast(),
                    name.len(),
                );
                SetFileInformationByHandle(h, FileRenameInfo, info.cast(), len as u32)?;
            }
        } else {
            let info = FILE_DISPOSITION_INFO_EX {
                Flags: FILE_DISPOSITION_FLAG_DELETE,
            };
            // SAFETY: same validated handle, synchronous fixed-size stack record.
            unsafe {
                SetFileInformationByHandle(
                    h,
                    FileDispositionInfoEx,
                    (&raw const info).cast(),
                    size_of::<FILE_DISPOSITION_INFO_EX>() as _,
                )?
            }
        }
        Ok(())
    }
}

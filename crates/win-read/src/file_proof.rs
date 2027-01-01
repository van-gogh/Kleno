// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::FileProof;
use std::io;

/// No partial proof. Blocked leaves are classified by VirtualFs::metrics without recall.
pub fn file_proof(path: &str) -> io::Result<FileProof> {
    #[cfg(windows)]
    {
        native::proof(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use crate::fs::{
        native::{blocked, check_parents},
        volume,
    };
    use std::{
        os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
        path::Path,
    };
    use windows::{
        Win32::{Foundation::HANDLE, Storage::FileSystem::*},
        core::HSTRING,
    };

    fn open(path: &str) -> io::Result<OwnedHandle> {
        let name = HSTRING::from(path);
        // SAFETY: The terminated path is live. Open only existing attributes without recall or resolution.
        let h = unsafe {
            CreateFileW(
                &name,
                FILE_READ_ATTRIBUTES.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS
                    | FILE_FLAG_OPEN_REPARSE_POINT
                    | FILE_FLAG_OPEN_NO_RECALL,
                None,
            )
        }
        .map_err(io::Error::other)?;
        // SAFETY: The successful CreateFile result transfers once to the RAII owner.
        Ok(unsafe { OwnedHandle::from_raw_handle(h.0) })
    }

    fn canonical(h: HANDLE, flags: GETFINALPATHNAMEBYHANDLE_FLAGS) -> io::Result<String> {
        let mut buf = vec![0; 32768];
        // SAFETY: Caller retains the opened handle. The API receives the entire writable slice.
        let n = unsafe { GetFinalPathNameByHandleW(h, &mut buf, flags) } as usize;
        if n == 0 || n >= buf.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        String::from_utf16(&buf[..n]).map_err(io::Error::other)
    }

    macro_rules! info {
        ($h:expr,$class:ident,$ty:ty) => {{
            let mut out = <$ty>::default();
            // SAFETY: Each call pairs a fixed information class with its exact, fully sized output.
            unsafe {
                GetFileInformationByHandleEx(
                    $h,
                    $class,
                    std::ptr::from_mut(&mut out).cast(),
                    size_of::<$ty>() as u32,
                )
            }
            .map_err(io::Error::other)?;
            out
        }};
    }
    fn identify(
        h: HANDLE,
        expected: &str,
        guid: &str,
    ) -> io::Result<(FILE_ID_INFO, String, FILE_BASIC_INFO)> {
        let name = canonical(h, VOLUME_NAME_DOS)?;
        let path = name
            .strip_prefix(r"\\?\")
            .ok_or(io::ErrorKind::InvalidData)?;
        let id = info!(h, FileIdInfo, FILE_ID_INFO);
        let basic = info!(h, FileBasicInfo, FILE_BASIC_INFO);
        if blocked(basic.FileAttributes)
            || id.FileId.Identifier == [0; 16]
            || id.VolumeSerialNumber == 0
            || path.to_lowercase() != expected.to_lowercase()
            || canonical(h, VOLUME_NAME_GUID)?.to_lowercase()
                != format!("{guid}{}", &path[3..]).to_lowercase()
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((id, path.to_owned(), basic))
    }
    pub(super) fn proof(path: &str) -> io::Result<FileProof> {
        let vol = volume::fixed_ntfs(path)?;
        let path = path.trim_end_matches('\\');
        let parent = Path::new(path)
            .parent()
            .and_then(Path::to_str)
            .ok_or(io::ErrorKind::InvalidInput)?;
        check_parents(Path::new(path))?;
        let dir = open(parent)?;
        let ph = HANDLE(dir.as_raw_handle());
        let (pid, _, attrs) = identify(ph, parent, &vol.guid)?;
        let file = open(path)?;
        let h = HANDLE(file.as_raw_handle());
        let (id, final_path, basic) = identify(h, path, &vol.guid)?;
        let standard = info!(h, FileStandardInfo, FILE_STANDARD_INFO);
        if pid.VolumeSerialNumber != id.VolumeSerialNumber
            || attrs.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0
            || standard.DeletePending.as_bool()
            || standard.NumberOfLinks == 0
            || basic.LastWriteTime <= 0
            || standard.EndOfFile < 0
            || standard.AllocationSize < 0
            || canonical(ph, VOLUME_NAME_DOS)?
                .strip_prefix(r"\\?\")
                .map(str::to_lowercase)
                != Some(parent.to_lowercase())
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(FileProof {
            volume_guid: vol.guid,
            volume_serial: id.VolumeSerialNumber,
            file_id: id.FileId.Identifier,
            final_path: final_path.into(),
            parent_id: pid.FileId.Identifier,
            logical_bytes: standard.EndOfFile as u64,
            allocated_bytes: standard.AllocationSize as u64,
            modified_filetime: basic.LastWriteTime as u64,
            link_count: standard.NumberOfLinks,
            attributes: basic.FileAttributes,
        })
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[test]
    fn own_binary_has_stable_identity_on_ntfs() {
        let exe = std::env::current_exe().unwrap();
        let path = exe.to_str().unwrap();
        if crate::fs::volume::fixed_ntfs(path).is_ok() {
            let a = file_proof(path).unwrap();
            assert_eq!(a, file_proof(path).unwrap());
            assert_eq!(a.logical_bytes, exe.metadata().unwrap().len());
            assert_ne!(a.file_id, a.parent_id);
        }
        assert!(file_proof(r"\\wsl$\Ubuntu\x").is_err());
    }
}

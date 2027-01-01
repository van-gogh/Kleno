// SPDX-License-Identifier: GPL-3.0-or-later
use std::{io, path::PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volume {
    pub root: PathBuf,
    pub guid: String,
}

fn dos(s: &str) -> &str {
    s.strip_prefix(r"\\?\").unwrap_or(s)
}

pub fn contains(root: &str, path: &str) -> bool {
    let r = dos(root).trim_end_matches('\\').to_lowercase();
    let p = dos(path).trim_end_matches('\\').to_lowercase();
    !r.is_empty()
        && (p == r
            || p.strip_prefix(&r)
                .is_some_and(|tail| tail.starts_with('\\')))
}

pub(crate) fn valid(path: &str) -> bool {
    path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && path.get(1..3) == Some(":\\")
        && (path.len() == 3
            || path[3..].trim_end_matches('\\').split('\\').all(|part| {
                !part.is_empty()
                    && !part.ends_with([' ', '.'])
                    && !part.contains([':', '/', '"', '*', '?', '<', '>', '|', '\0'])
            }))
}

#[cfg(windows)]
pub(crate) fn local_path(path: &str) -> bool {
    use windows::{Win32::Storage::FileSystem::GetDriveTypeW, core::HSTRING};
    if !valid(path) {
        return false;
    }
    // SAFETY: The validated drive root is NUL terminated for this query.
    unsafe { GetDriveTypeW(&HSTRING::from(&path[..3])) == 3 }
}

#[cfg(windows)]
pub fn fixed_ntfs(path: &str) -> io::Result<Volume> {
    use windows::{Win32::Storage::FileSystem::*, core::HSTRING};
    if !local_path(path) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let root = &path[..3];
    let name = HSTRING::from(root);
    let mut fs = [0u16; 32];
    let mut guid = [0u16; 64];
    // SAFETY: Both slices have exclusive storage. The terminated root lives through both calls.
    unsafe {
        GetVolumeInformationW(&name, None, None, None, None, Some(&mut fs))
            .map_err(io::Error::other)?;
        GetVolumeNameForVolumeMountPointW(&name, &mut guid).map_err(io::Error::other)?;
    }
    if !fs.starts_with(&[78, 84, 70, 83, 0]) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let len = guid
        .iter()
        .position(|c| *c == 0)
        .ok_or(io::ErrorKind::InvalidData)?;
    let guid = String::from_utf16(&guid[..len]).map_err(io::Error::other)?;
    if !guid.starts_with(r"\\?\Volume{") || !guid.ends_with(r"}\") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Volume {
        root: root.into(),
        guid,
    })
}

/// Drive-letter volumes only. Paths crossing a volume mount reparse point are rejected.
#[cfg(windows)]
pub fn volumes() -> io::Result<Vec<Volume>> {
    use windows::Win32::Storage::FileSystem::GetLogicalDrives;
    // SAFETY: This read has no pointer parameters or retained state.
    let mask = unsafe { GetLogicalDrives() };
    if mask == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((0..26)
        .filter(|i| mask & (1 << i) != 0)
        .filter_map(|i| fixed_ntfs(&format!("{}:\\", char::from(b'A' + i))).ok())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundaries() {
        assert!(contains(r"C:\Data\", r"\\?\c:\DATA\x"));
        assert!(!contains(r"C:\Data", r"C:\Database"));
        for bad in [r"\\wsl$\Ubuntu", r"C:\a\..\b", r"C:\x:ads", r"D:\x.\z"] {
            assert!(!valid(bad))
        }
    }
}

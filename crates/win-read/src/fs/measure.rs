// SPDX-License-Identifier: GPL-3.0-or-later
use super::{
    native::{attributes, blocked, check_parents, cloud},
    *,
};
use std::{
    os::windows::io::{FromRawHandle, OwnedHandle},
    path::Path,
};
use windows::{
    Win32::{
        Foundation::{ERROR_SUCCESS, GetLastError, SetLastError},
        Storage::FileSystem::*,
    },
    core::{HSTRING, PCWSTR},
};
fn join(high: u32, low: u32) -> u64 {
    (u64::from(high) << 32) | u64::from(low)
}

fn compressed(path: PCWSTR) -> Option<u64> {
    let mut high = 0;
    // SAFETY: Thread-local error state disambiguates a valid all-ones low word.
    unsafe { SetLastError(ERROR_SUCCESS) };
    // SAFETY: Path is backed by the caller's HSTRING, high is a live output.
    let low = unsafe { GetCompressedFileSizeW(path, Some(&mut high)) };
    // SAFETY: Read the calling thread's last error immediately on ambiguous result.
    if low == INVALID_FILE_SIZE && unsafe { GetLastError() } != ERROR_SUCCESS {
        return None;
    }
    Some(join(high, low))
}

fn fallback(meta: &WIN32_FILE_ATTRIBUTE_DATA) -> Measurement {
    let attrs = meta.dwFileAttributes;
    let logical = if attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        0
    } else {
        join(meta.nFileSizeHigh, meta.nFileSizeLow)
    };
    // No link count or reliable allocation available. Never claim reclaimable bytes.
    (
        SizeMetrics::new(
            logical,
            0,
            0,
            cloud(attrs),
            attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0,
        ),
        None,
    )
}

pub(in crate::fs) fn measure(input: &str) -> io::Result<Measurement> {
    if !volume::local_path(input) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let path = Path::new(input).components().as_path();
    if let Some(parent) = path.parent() {
        check_parents(parent)?;
    }
    let name = HSTRING::from(path);
    let wide = PCWSTR(name.as_ptr());
    let meta = attributes(&name)?;
    if blocked(meta.dwFileAttributes) || meta.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        return Ok(fallback(&meta));
    }
    // SAFETY: NUL-terminated name stays live. Only open existing attributes, never data.
    let Ok(handle) = (unsafe {
        CreateFileW(
            wide,
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL,
            None,
        )
    }) else {
        return Ok(fallback(&meta));
    };
    // SAFETY: CreateFileW succeeded and ownership transfers exactly once until scope exit.
    let _owned = unsafe { OwnedHandle::from_raw_handle(handle.0) };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The owned handle is live and info is an exclusive full-size output.
    if unsafe { GetFileInformationByHandle(handle, &mut info) }.is_err() {
        return Ok(fallback(&meta));
    }
    let attrs = info.dwFileAttributes;
    let logical = join(info.nFileSizeHigh, info.nFileSizeLow);
    let mut standard = FILE_STANDARD_INFO::default();
    // SAFETY: FileStandardInfo matches the writable buffer and its exact size.
    let allocation = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileStandardInfo,
            std::ptr::from_mut(&mut standard).cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    }
    .ok()
    .and_then(|_| u64::try_from(standard.AllocationSize).ok());
    let allocated = if blocked(attrs) || attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        Some(0)
    } else if attrs & (FILE_ATTRIBUTE_COMPRESSED | FILE_ATTRIBUTE_SPARSE_FILE).0 != 0 {
        compressed(wide)
    } else {
        allocation
    };
    let mut size = SizeMetrics::new(
        logical,
        allocated.unwrap_or_default(),
        info.nNumberOfLinks,
        cloud(attrs),
        attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0,
    );
    if attrs & FILE_ATTRIBUTE_READONLY.0 != 0 || allocated.is_none() {
        size.reclaimable_bytes = 0;
    }
    Ok((
        size,
        Some((
            info.dwVolumeSerialNumber,
            join(info.nFileIndexHigh, info.nFileIndexLow),
        )),
    ))
}

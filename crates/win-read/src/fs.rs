// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{SizeMetrics, VirtualFs};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Default)]
struct Listing {
    owners: HashMap<(u32, u64), String>,
    denied: HashSet<String>,
}

impl Listing {
    fn charge(&mut self, identity: (u32, u64), path: &str, size: &mut SizeMetrics) {
        if size.hard_link_count > 1 && identity.1 != 0 {
            let owner = self
                .owners
                .entry(identity)
                .or_insert_with(|| path.to_owned());
            if owner != path {
                size.allocated_bytes = 0;
            }
        }
    }
}

// Each &WindowsFs call site gets a fresh scan. VirtualFs has no identity field,
// so attach hard-link accounting to the listing, never to a global cache.
pub struct WindowsFs {
    listing: RefCell<Option<Listing>>,
    cancel: Option<Arc<AtomicBool>>,
    limit: usize,
    depth: usize,
}

#[allow(non_upper_case_globals, clippy::declare_interior_mutable_const)]
pub const WindowsFs: WindowsFs = WindowsFs {
    listing: RefCell::new(None),
    cancel: None,
    limit: 8_192,
    depth: 8,
};

impl WindowsFs {
    pub fn bounded(cancel: Arc<AtomicBool>, limit: usize, depth: usize) -> Self {
        Self {
            cancel: Some(cancel),
            limit: limit.min(100_000),
            depth: depth.clamp(1, 64),
            ..WindowsFs
        }
    }

    fn check(&self) -> io::Result<()> {
        if self
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
        {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    }
}

impl VirtualFs for WindowsFs {
    fn list(&self, root: &str) -> io::Result<Vec<String>> {
        self.check()?;
        self.listing.take();
        let mut listing = Listing::default();
        let paths = native::walk(self, root, &mut listing)?;
        self.listing.replace(Some(listing));
        Ok(paths)
    }

    fn metrics(&self, path: &str) -> io::Result<SizeMetrics> {
        self.check()?;
        let mut listing = self.listing.borrow_mut();
        if listing.as_ref().is_some_and(|l| l.denied.contains(path)) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let (mut size, identity) = native::measure(path)?;
        if let (Some(l), Some(id)) = (listing.as_mut(), identity) {
            l.charge(id, path, &mut size);
        }
        Ok(size)
    }
}

type Measurement = (SizeMetrics, Option<(u32, u64)>);

#[cfg(not(windows))]
mod native {
    use super::*;
    pub(super) fn walk(_: &WindowsFs, _: &str, _: &mut Listing) -> io::Result<Vec<String>> {
        Err(io::ErrorKind::Unsupported.into())
    }
    pub(super) fn measure(_: &str) -> io::Result<Measurement> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(windows)]
pub(crate) mod native {
    use super::*;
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

    pub(crate) fn cloud(attrs: u32) -> bool {
        attrs
            & (FILE_ATTRIBUTE_OFFLINE
                | FILE_ATTRIBUTE_RECALL_ON_OPEN
                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
                .0
            != 0
    }

    pub(crate) fn blocked(attrs: u32) -> bool {
        cloud(attrs) || attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    }

    fn attributes(name: &HSTRING) -> io::Result<WIN32_FILE_ATTRIBUTE_DATA> {
        let mut meta = WIN32_FILE_ATTRIBUTE_DATA::default();
        // SAFETY: Query attributes without opening recall-on-open placeholders.
        // The terminated path and matching standard data buffer outlive this call.
        unsafe {
            GetFileAttributesExW(
                PCWSTR(name.as_ptr()),
                GetFileExInfoStandard,
                std::ptr::from_mut(&mut meta).cast(),
            )
        }
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xffff))?;
        Ok(meta)
    }

    // jwalk follows a symlink supplied as its root even with follow_links(false).
    pub(crate) fn check_parents(path: &Path) -> io::Result<u32> {
        let mut attrs = 0;
        let mut current = std::path::PathBuf::new();
        for part in path.components() {
            if matches!(part, std::path::Component::ParentDir) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            current.push(part);
            if matches!(part, std::path::Component::Prefix(_)) {
                continue;
            }
            attrs = attributes(&HSTRING::from(current.as_path()))?.dwFileAttributes;
            if blocked(attrs) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
        }
        Ok(attrs)
    }

    pub(super) fn walk(
        source: &WindowsFs,
        root: &str,
        listing: &mut Listing,
    ) -> io::Result<Vec<String>> {
        let path = Path::new(root);
        if !path.is_absolute() || root.contains('\0') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if check_parents(path)? & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        let cancel = source.cancel.clone();
        let budget = std::sync::atomic::AtomicUsize::new(source.limit);
        let walker = jwalk::WalkDir::new(path)
            .follow_links(false)
            .skip_hidden(false)
            .max_depth(source.depth)
            .parallelism(jwalk::Parallelism::RayonNewPool(4))
            .process_read_dir(move |depth, _, _, children| {
                if depth.is_none() {
                    return;
                }
                if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
                    children.clear();
                    return;
                }
                let left = budget
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                        Some(n.saturating_sub(children.len()))
                    })
                    .unwrap_or_default();
                let exhausted = left <= children.len();
                children.truncate(left);
                for entry in children.iter_mut().flatten() {
                    if entry.read_children_path.is_some()
                        && (exhausted
                            || !attributes(&HSTRING::from(entry.path().as_path()))
                                .is_ok_and(|m| !blocked(m.dwFileAttributes)))
                    {
                        entry.read_children_path = None;
                    }
                }
            });
        let mut paths = Vec::new();
        let mut bytes = 0;
        for result in walker {
            source.check()?;
            let entry = match result {
                Ok(e) => e,
                Err(e) if e.depth() == 0 => {
                    return Err(e.into_io_error().unwrap_or(io::ErrorKind::Other.into()));
                }
                Err(e) => {
                    if let Some(p) = e.path().and_then(Path::to_str)
                        && e.io_error()
                            .is_some_and(|err| err.kind() == io::ErrorKind::PermissionDenied)
                    {
                        listing.denied.insert(p.into());
                        paths.push(p.into());
                    }
                    continue;
                }
            };
            if entry.depth == 0 {
                if let Some(e) = entry.read_children_error {
                    return Err(e.into_io_error().unwrap_or(io::ErrorKind::Other.into()));
                }
                continue;
            }
            let Ok(mut p) = entry.path().into_os_string().into_string() else {
                continue;
            };
            if entry.file_type().is_dir() {
                p.push('\\');
            }
            bytes += p.len();
            if bytes > 16 * 1024 * 1024 {
                break;
            }
            if entry
                .read_children_error
                .as_ref()
                .and_then(|e| e.io_error())
                .is_some_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
            {
                listing.denied.insert(p.clone());
            }
            paths.push(p);
        }
        source.check()?;
        Ok(paths)
    }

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
                if blocked(attrs) { 0 } else { logical },
                0,
                cloud(attrs),
                attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0,
            ),
            None,
        )
    }

    pub(super) fn measure(input: &str) -> io::Result<Measurement> {
        if input.contains('\0') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let path = Path::new(input).components().as_path();
        let name = HSTRING::from(path);
        let wide = PCWSTR(name.as_ptr());
        let meta = attributes(&name)?;
        if blocked(meta.dwFileAttributes) || meta.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0
        {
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
                FILE_FLAG_BACKUP_SEMANTICS
                    | FILE_FLAG_OPEN_REPARSE_POINT
                    | FILE_FLAG_OPEN_NO_RECALL,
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
            compressed(wide).or(allocation)
        } else {
            allocation
        };
        let mut size = SizeMetrics::new(
            logical,
            allocated.unwrap_or(logical),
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_and_index_are_scoped_to_listing() {
        let mut listing = Listing::default();
        for (vol, path, expected) in [(1, "a", 4096), (1, "b", 0), (2, "b", 4096), (1, "a", 4096)] {
            let mut size = SizeMetrics::new(1, 4096, 2, false, false);
            listing.charge((vol, 7), path, &mut size);
            assert_eq!(size.allocated_bytes, expected);
            assert_eq!(size.reclaimable_bytes, 0);
        }
    }

    #[test]
    fn cancelled_before_any_io() {
        let fs = WindowsFs::bounded(Arc::new(AtomicBool::new(true)), 10, 2);
        assert_eq!(fs.list("").unwrap_err().kind(), io::ErrorKind::Interrupted);
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::{CandidateId, FileLockHolder};
use std::io;

// The default host has no trusted ID-to-file mapping and must not open a session.
pub fn query_file_locks(_id: &CandidateId) -> io::Result<Vec<FileLockHolder>> {
    Ok(Vec::new())
}

#[cfg(windows)]
pub use native::query_mapped_file;

#[cfg(windows)]
mod native {
    use super::*;
    use crate::fs::native::{blocked, check_parents};
    use std::{fs, os::windows::fs::MetadataExt, path::Path};
    use windows::{
        Win32::{
            Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS, WIN32_ERROR},
            Storage::FileSystem::GetDriveTypeW,
            System::RestartManager::*,
        },
        core::{HSTRING, PCWSTR, PWSTR},
    };

    fn invalid() -> io::Error {
        io::ErrorKind::InvalidInput.into()
    }

    fn local_syntax(path: &str) -> bool {
        let bytes = path.as_bytes();
        if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || &bytes[1..3] != b":\\" {
            return false;
        }
        path[3..].split('\\').all(|part| {
            if part.is_empty()
                || part.ends_with(['.', ' '])
                || part.contains([':', '/', '*', '?', '"', '<', '>', '|'])
                || part.chars().any(char::is_control)
            {
                return false;
            }
            let base = part
                .split('.')
                .next()
                .unwrap_or_default()
                .trim_end()
                .to_ascii_uppercase();
            !matches!(
                base.as_str(),
                "CON" | "AUX" | "NUL" | "PRN" | "CONIN$" | "CONOUT$"
            ) && !["LPT", "COM"].iter().any(|prefix| {
                base.strip_prefix(prefix)
                    .is_some_and(|s| s.chars().count() == 1 && "0123456789¹²³".contains(s))
            })
        })
    }

    fn validate(path: &str) -> io::Result<()> {
        if !local_syntax(path) {
            return Err(invalid());
        }
        let drive = HSTRING::from(&path[..3]);
        // SAFETY: drive is a live, terminated X:\ root. Only removable/fixed drives qualify.
        if !matches!(unsafe { GetDriveTypeW(PCWSTR(drive.as_ptr())) }, 2 | 3) {
            return Err(invalid());
        }
        check_parents(Path::new(path))?;
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file() || blocked(meta.file_attributes()) {
            return Err(invalid());
        }
        Ok(())
    }

    struct Session(u32);

    impl Drop for Session {
        fn drop(&mut self) {
            // SAFETY: Created only after successful start. Session has a single owner.
            let _ = unsafe { RmEndSession(self.0) };
        }
    }

    fn checked(status: WIN32_ERROR) -> io::Result<()> {
        if status == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(status.0 as i32))
        }
    }

    fn string(value: &[u16]) -> String {
        String::from_utf16_lossy(value.split(|&c| c == 0).next().unwrap_or_default())
    }

    fn holders(
        mut get: impl FnMut(&mut [RM_PROCESS_INFO], &mut u32, &mut u32) -> WIN32_ERROR,
    ) -> io::Result<Vec<FileLockHolder>> {
        let mut entries = Vec::new();
        for _ in 0..=3 {
            let mut needed = 0;
            let mut count = entries.len() as u32;
            let status = get(&mut entries, &mut needed, &mut count);
            if status == ERROR_MORE_DATA {
                if needed > 65_536 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                entries.resize(needed as usize, RM_PROCESS_INFO::default());
                continue;
            }
            checked(status)?;
            return Ok(entries
                .iter()
                .take(count as usize)
                .map(|entry| {
                    let service = string(&entry.strServiceShortName);
                    FileLockHolder {
                        pid: entry.Process.dwProcessId,
                        process_name: string(&entry.strAppName),
                        service_name: (!service.is_empty()).then_some(service),
                    }
                })
                .collect());
        }
        Err(io::ErrorKind::WouldBlock.into())
    }

    /// Backend-only. Call after resolving one candidate against the current scan.
    pub fn query_mapped_file(path: &str) -> io::Result<Vec<FileLockHolder>> {
        validate(path)?;
        let name = HSTRING::from(path);
        let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
        let mut handle = 0;
        // SAFETY: Outputs are exclusive and key includes room for the NUL.
        checked(unsafe { RmStartSession(&mut handle, 0, PWSTR(key.as_mut_ptr())) })?;
        let session = Session(handle);
        // SAFETY: One validated terminated name lives through registration on this session.
        checked(unsafe {
            RmRegisterResources(session.0, Some(&[PCWSTR(name.as_ptr())]), None, None)
        })?;
        holders(|entries, needed, count| {
            let output = (!entries.is_empty()).then_some(entries.as_mut_ptr());
            let mut reasons = 0;
            // SAFETY: count equals slice capacity in records, all outputs are live and disjoint.
            unsafe { RmGetList(session.0, needed, count, output, &mut reasons) }
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn reject_non_file_syntax_before_io() {
            for path in [
                r"\\server\share\f",
                r"\\?\C:\f",
                r"C:foo",
                r"C:\foo\",
                r"C:\..\f",
                r"C:\COM1.txt",
                r"C:\f:stream",
                "C:\\a\0b",
            ] {
                assert!(!local_syntax(path));
            }
            assert!(local_syntax(r"C:\dir\file.txt"));
        }

        #[test]
        fn list_grows_then_succeeds_or_stops() {
            let result = holders(|buf, needed, count| {
                if buf.len() < 2 {
                    *needed = *count + 1;
                    return ERROR_MORE_DATA;
                }
                buf[0].Process.dwProcessId = 123;
                *count = 1;
                ERROR_SUCCESS
            })
            .unwrap();
            assert_eq!(result.len(), 1);
            assert_eq!(result[0].pid, 123);
            let mut calls = 0;
            assert!(
                holders(|_, _, _| {
                    calls += 1;
                    ERROR_MORE_DATA
                })
                .is_err()
            );
            assert_eq!(calls, 4);
        }
    }
}

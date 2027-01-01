// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::VirtualRegistry;
use std::io;

#[cfg(windows)]
mod run;
#[cfg(windows)]
#[path = "task_proof.rs"]
pub mod task_proof;
#[cfg(windows)]
pub use run::{RunValue, current_sid, run_values};

#[cfg(windows)]
mod capture;
#[cfg(windows)]
pub use capture::ScanRegistry;

#[cfg(windows)]
fn string_value(bytes: &[u8]) -> Option<String> {
    let (pairs, tail) = bytes.as_chunks::<2>();
    let (nul, text) = pairs.split_last()?;
    if !tail.is_empty() || *nul != [0, 0] || text.contains(&[0, 0]) {
        return None;
    }
    char::decode_utf16(text.iter().copied().map(u16::from_le_bytes))
        .collect::<Result<String, _>>()
        .ok()
}

pub struct WindowsRegistry;
pub(crate) type Rows = Vec<(String, String)>;

// VirtualRegistry has only a pair-based query. @ queries keep native reads behind that seam.
impl VirtualRegistry for WindowsRegistry {
    fn values(&self, key: &str) -> io::Result<Rows> {
        match key {
            "@folders" => Ok(crate::known_folders::roots()),
            "@apps" => Ok(crate::uninstall::rows(&crate::uninstall::inventory())),
            "@appdata" => {
                // Avoid walking every user's entire cache just to match top-level names.
                let mut dirs = vec![("enumerated".into(), String::new())];
                for name in ["LocalAppData", "RoamingAppData"] {
                    if let Ok(root) = crate::known_folders::folder(name)
                        && let Ok(children) = std::fs::read_dir(root)
                    {
                        for child in children.flatten() {
                            if child.file_type().is_ok_and(|t| t.is_dir()) {
                                dirs.push((
                                    name.into(),
                                    child.path().to_string_lossy().into_owned(),
                                ));
                            }
                        }
                    }
                }
                Ok(dirs)
            }
            #[cfg(windows)]
            "@tasks" | "@startup-tasks" => {
                task_proof::rows(&task_proof::task_proofs()?, key == "@startup-tasks")
            }
            #[cfg(windows)]
            "@run-proofs" => Ok(run_values()?
                .into_iter()
                .filter_map(|r| Some((r.name.clone(), r.command()?)))
                .collect()),
            #[cfg(windows)]
            "@store-startup" => Ok(crate::uninstall::packages(true)),
            #[cfg(windows)]
            _ if key.starts_with("@link:") => Ok(native::shortcut(&read_link(&key[6..])?)),
            #[cfg(windows)]
            _ => native::read(key),
            #[cfg(not(windows))]
            _ => Err(io::ErrorKind::Unsupported.into()),
        }
    }
}

#[cfg(windows)]
pub(super) mod native {
    use super::*;
    use windows::{
        Win32::System::Com::*,
        Win32::UI::Shell::*,
        core::{HSTRING, Interface},
    };
    use winreg::{RegKey, enums::*, types::FromRegValue};

    pub(super) fn read(key: &str) -> io::Result<Rows> {
        let (hive, path) = key.split_once('\\').ok_or(io::ErrorKind::InvalidInput)?;
        let (root, view) = match hive {
            "HKLM" | "HKLM64" => (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY),
            "HKLM32" => (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY),
            "HKCU" | "HKCU64" => (HKEY_CURRENT_USER, KEY_WOW64_64KEY),
            "HKCU32" => (HKEY_CURRENT_USER, KEY_WOW64_32KEY),
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        };
        let (path, children) = path
            .strip_suffix(r"\*")
            .map_or((path, false), |p| (p, true));
        if path.contains('\0')
            || path
                .split(['\\', '/'])
                .any(|s| s.is_empty() || s.trim().eq_ignore_ascii_case("StartupApproved"))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let key = RegKey::predef(root).open_subkey_with_flags(path, KEY_READ | view)?;
        if children {
            return key
                .enum_keys()
                .map(|k| Ok((k.map_err(io::Error::other)?, String::new())))
                .collect();
        }
        let mut rows = vec![];
        for value in key.enum_values() {
            // A partial registration must never look like a missing uninstaller.
            let (name, raw) = value?;
            if [
                "UninstallString",
                "QuietUninstallString",
                "BasePath",
                "PackageFamilyName",
                "InstallLocation",
                "ProductCode",
            ]
            .iter()
            .any(|k| name.eq_ignore_ascii_case(k))
            {
                if !matches!(raw.vtype, REG_SZ | REG_EXPAND_SZ) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                rows.push((
                    name,
                    string_value(&raw.bytes).ok_or(io::ErrorKind::InvalidData)?,
                ));
                continue;
            }
            let data = match raw.vtype {
                REG_SZ | REG_EXPAND_SZ if raw.bytes.len().is_multiple_of(2) => {
                    String::from_reg_value(&raw)?
                }
                REG_DWORD if raw.bytes.len() == 4 => u32::from_reg_value(&raw)?.to_string(),
                _ => continue,
            };
            rows.push((name, data));
        }
        Ok(rows)
    }

    pub(super) struct Apartment(bool);

    impl Apartment {
        pub(super) fn enter() -> Self {
            // SAFETY: No reserved pointer. Balance successful initialization on this thread only.
            Self(unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.is_ok())
        }
    }

    impl Drop for Apartment {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: Local COM interfaces have dropped before the matching apartment guard.
                unsafe { CoUninitialize() }
            }
        }
    }

    pub fn read_link(path: &str) -> io::Result<LinkProof> {
        if !path.to_ascii_lowercase().ends_with(".lnk") {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let source = crate::fs::file_proof(path)?;
        if source.link_count != 1 || source.attributes & 0x10 != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let _apt = Apartment::enter();
        let mut buffer = vec![0u16; 32768];
        let decode = |buf: &[u16]| -> io::Result<String> {
            let n = buf
                .iter()
                .position(|b| *b == 0)
                .filter(|n| *n < buf.len() - 1)
                .ok_or(io::ErrorKind::InvalidData)?;
            String::from_utf16(&buf[..n]).map_err(io::Error::other)
        };
        // SAFETY: Local COM references and the UTF-16 buffers outlive all reads. Never call Resolve.
        unsafe {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.cast::<IPersistFile>()?
                .Load(&HSTRING::from(path), STGM_READ)?;
            let flags = link.cast::<IShellLinkDataList>()?.GetFlags()?;
            if flags
                & (SLDF_RUNAS_USER.0
                    | SLDF_HAS_DARWINID.0
                    | SLDF_HAS_EXP_SZ.0
                    | SLDF_ALLOW_LINK_TO_LINK.0) as u32
                != 0
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            link.GetPath(&mut buffer, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32)?;
            let target = decode(&buffer)?;
            buffer.fill(0);
            link.GetArguments(&mut buffer)?;
            let arguments = decode(&buffer)?;
            buffer.fill(0);
            link.GetWorkingDirectory(&mut buffer)?;
            let working_dir = decode(&buffer)?;
            if source != crate::fs::file_proof(path)? {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(LinkProof {
                source,
                target,
                arguments,
                working_dir,
            })
        }
    }

    pub(super) fn shortcut(link: &LinkProof) -> Rows {
        let target = link.target.clone();
        let status = if !crate::uninstall::local(&target)
            || !link.arguments.is_empty()
            || !(link.working_dir.is_empty()
                || target.rsplit_once('\\').is_some_and(|(p, _)| {
                    p.eq_ignore_ascii_case(link.working_dir.trim_end_matches('\\'))
                })) {
            "unknown"
        } else {
            match std::fs::symlink_metadata(&target) {
                Ok(m) if m.is_file() => "present",
                Err(e) if e.kind() == io::ErrorKind::NotFound => "missing",
                _ => "unknown",
            }
        };
        vec![(status.into(), target)]
    }
}

#[cfg(windows)]
pub use native::read_link;
pub struct LinkProof {
    pub source: kleno_domain::FileProof,
    pub target: String,
    pub arguments: String,
    pub working_dir: String,
}

#[cfg(all(test, windows))]
#[test]
fn forbidden_key_is_rejected_before_io() {
    for key in [
        r"HKCU\StartupApproved",
        r"HKLM32\X\STARTUPAPPROVED\*",
        r"HKCU\X/StartupApproved/Run",
    ] {
        assert_eq!(
            WindowsRegistry.values(key).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

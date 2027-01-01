// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::VirtualRegistry;
use std::io;

pub struct WindowsRegistry;
pub(crate) type Rows = Vec<(String, String)>;

// VirtualRegistry has only a pair-based query. @ queries keep native reads behind that seam.
impl VirtualRegistry for WindowsRegistry {
    fn values(&self, key: &str) -> io::Result<Rows> {
        match key {
            "@folders" => Ok(crate::known_folders::roots()),
            "@apps" => Ok(crate::uninstall::rows()),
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
            "@tasks" => native::tasks().map_err(io::Error::other),
            #[cfg(windows)]
            "@store-startup" => Ok(crate::uninstall::packages(true)),
            #[cfg(windows)]
            _ if key.starts_with("@link:") => native::shortcut(&key[6..]).map_err(io::Error::other),
            #[cfg(windows)]
            _ => native::read(key),
            #[cfg(not(windows))]
            _ => Err(io::ErrorKind::Unsupported.into()),
        }
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use windows::{
        Win32::System::{Com::*, TaskScheduler::*},
        Win32::UI::Shell::{IShellLinkW, SLGP_RAWPATH, ShellLink},
        core::{BSTR, HSTRING, Interface, Result, VARIANT},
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
                .split('\\')
                .any(|s| s.eq_ignore_ascii_case("StartupApproved"))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let key = RegKey::predef(root).open_subkey_with_flags(path, KEY_READ | view)?;
        if children {
            return Ok(key
                .enum_keys()
                .filter_map(std::result::Result::ok)
                .map(|k| (k, String::new()))
                .collect());
        }
        let mut rows = vec![];
        for value in key.enum_values() {
            // A partial registration must never look like a missing uninstaller.
            let (name, raw) = value?;
            let data = match raw.vtype {
                REG_SZ | REG_EXPAND_SZ if raw.bytes.len() % 2 == 0 => String::from_reg_value(&raw)?,
                REG_DWORD if raw.bytes.len() == 4 => u32::from_reg_value(&raw)?.to_string(),
                _ if name.eq_ignore_ascii_case("UninstallString")
                    || name.eq_ignore_ascii_case("QuietUninstallString") =>
                {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                _ => continue,
            };
            rows.push((name, data));
        }
        Ok(rows)
    }

    struct Apartment(bool);

    impl Apartment {
        fn enter() -> Self {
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

    pub(super) fn shortcut(path: &str) -> Result<Rows> {
        if !path.to_ascii_lowercase().ends_with(".lnk") || !crate::uninstall::local(path) {
            return Ok(vec![]);
        }
        let _apt = Apartment::enter();
        let mut buffer = [0u16; 32768];
        // SAFETY: COM wrappers own references, path and buffer live across Load/GetPath. Never Resolve.
        unsafe {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.cast::<IPersistFile>()?
                .Load(&HSTRING::from(path), STGM_READ)?;
            link.GetPath(&mut buffer, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32)?;
        }
        let len = buffer.iter().position(|c| *c == 0).unwrap_or(0);
        let target = String::from_utf16(&buffer[..len]).unwrap_or_default();
        let status = if crate::uninstall::local(&target) {
            match std::fs::symlink_metadata(&target) {
                Ok(m) if m.is_file() => "present",
                Err(e) if e.kind() == io::ErrorKind::NotFound => "missing",
                _ => "unknown",
            }
        } else {
            "unknown"
        };
        Ok(vec![(status.into(), target)])
    }

    fn startup_task(task: IRegisteredTask) -> Result<Option<(String, String)>> {
        // SAFETY: Owned COM references outlive calls. Each output points to a live initialized local.
        unsafe {
            let def = task.Definition()?;
            let triggers = def.Triggers()?;
            let mut count = 0;
            triggers.Count(&mut count)?;
            for i in 1..=count {
                let mut kind = TASK_TRIGGER_TYPE2::default();
                triggers.get_Item(i)?.Type(&mut kind)?;
                if matches!(kind, TASK_TRIGGER_BOOT | TASK_TRIGGER_LOGON) {
                    let mut command = BSTR::new();
                    def.Actions()?
                        .get_Item(1)?
                        .cast::<IExecAction>()?
                        .Path(&mut command)?;
                    let enabled = task.Enabled()?.as_bool();
                    return Ok(Some((
                        task.Path()?.to_string(),
                        format!("{enabled}\t{command}"),
                    )));
                }
            }
        }
        Ok(None)
    }

    pub(super) fn tasks() -> Result<Rows> {
        let _apt = Apartment::enter();
        let mut result = vec![];
        let empty = VARIANT::default();
        // SAFETY: Local service with empty credentials. RAII owns all interfaces and index variants.
        unsafe {
            let service: ITaskService =
                CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
            service.Connect(&empty, &empty, &empty, &empty)?;
            let mut pending = vec![service.GetFolder(&BSTR::from("\\"))?];
            while let Some(folder) = pending.pop() {
                if let Ok(children) = folder.GetFolders(0) {
                    for i in 1..=children.Count().unwrap_or(0) {
                        if let Ok(child) = children.get_Item(&VARIANT::from(i)) {
                            pending.push(child);
                        }
                    }
                }
                if let Ok(tasks) = folder.GetTasks(0) {
                    for i in 1..=tasks.Count().unwrap_or(0) {
                        if let Ok(task) = tasks.get_Item(&VARIANT::from(i))
                            && let Ok(Some(row)) = startup_task(task)
                        {
                            result.push(row);
                        }
                    }
                }
            }
        }
        Ok(result)
    }
}

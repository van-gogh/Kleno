// SPDX-License-Identifier: GPL-3.0-or-later
use std::{env, io, path::PathBuf};

pub fn local_app_data() -> io::Result<PathBuf> {
    folder("LocalAppData")
}

pub fn folder(name: &str) -> io::Result<PathBuf> {
    if name == "Temp" {
        return Ok(env::temp_dir());
    }
    #[cfg(windows)]
    if let Ok(path) = shell_folder(name) {
        return Ok(path);
    }
    let (var, suffix) = match name {
        "Profile" => ("USERPROFILE", r""),
        "Recent" => ("APPDATA", r"Microsoft\Windows\Recent"),
        "LocalAppData" => ("LOCALAPPDATA", ""),
        "RoamingAppData" => ("APPDATA", ""),
        "ProgramData" => ("ProgramData", ""),
        "Windows" => ("SystemRoot", ""),
        "ProgramFiles" => ("ProgramFiles", ""),
        "ProgramFilesX86" => ("ProgramFiles(x86)", ""),
        "Desktop" | "Downloads" => ("USERPROFILE", name),
        "StartMenu" => ("APPDATA", r"Microsoft\Windows\Start Menu"),
        "Programs" => ("APPDATA", r"Microsoft\Windows\Start Menu\Programs"),
        "CommonPrograms" => ("ProgramData", r"Microsoft\Windows\Start Menu\Programs"),
        "Startup" => ("APPDATA", r"Microsoft\Windows\Start Menu\Programs\Startup"),
        "CommonStartup" => (
            "ProgramData",
            r"Microsoft\Windows\Start Menu\Programs\Startup",
        ),
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let mut path = env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or(io::ErrorKind::NotFound)?;
    if !suffix.is_empty() {
        path.push(suffix);
    }
    Ok(path)
}

pub(crate) fn roots() -> Vec<(String, String)> {
    [
        "LocalAppData",
        "RoamingAppData",
        "ProgramData",
        "StartMenu",
        "Programs",
        "CommonPrograms",
        "Startup",
        "CommonStartup",
        "Downloads",
        "Desktop",
        "Windows",
        "ProgramFiles",
        "ProgramFilesX86",
        "Temp",
    ]
    .into_iter()
    .filter_map(|name| {
        Some((
            name.into(),
            folder(name).ok()?.into_os_string().into_string().ok()?,
        ))
    })
    .collect()
}

#[cfg(windows)]
pub(crate) fn shell_folder(name: &str) -> io::Result<PathBuf> {
    use windows::{
        Win32::{System::Com::CoTaskMemFree, UI::Shell::*},
        core::PWSTR,
    };
    struct Buffer(PWSTR);
    impl Drop for Buffer {
        fn drop(&mut self) {
            // SAFETY: This unique SHGetKnownFolderPath allocation is released once after copying.
            unsafe { CoTaskMemFree(Some(self.0.as_ptr().cast())) }
        }
    }
    let id = match name {
        "Profile" => FOLDERID_Profile,
        "Recent" => FOLDERID_Recent,
        "LocalAppData" => FOLDERID_LocalAppData,
        "RoamingAppData" => FOLDERID_RoamingAppData,
        "ProgramData" => FOLDERID_ProgramData,
        "StartMenu" => FOLDERID_StartMenu,
        "Programs" => FOLDERID_Programs,
        "CommonPrograms" => FOLDERID_CommonPrograms,
        "Startup" => FOLDERID_Startup,
        "CommonStartup" => FOLDERID_CommonStartup,
        "Downloads" => FOLDERID_Downloads,
        "Desktop" => FOLDERID_Desktop,
        "Windows" => FOLDERID_Windows,
        "ProgramFiles" => FOLDERID_ProgramFiles,
        "ProgramFilesX86" => FOLDERID_ProgramFilesX86,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    // SAFETY: GUID lives through the call, null token selects the current user, Buffer owns the result.
    let buf = Buffer(
        unsafe { SHGetKnownFolderPath(&id, KF_FLAG_DONT_VERIFY, None) }
            .map_err(io::Error::other)?,
    );
    // SAFETY: The shell supplies a terminated UTF-16 string valid until Buffer drops.
    let path = unsafe { buf.0.to_string() }.map_err(io::Error::other)?;
    Ok(path.into())
}

// SPDX-License-Identifier: GPL-3.0-or-later
use std::{env, io, path::PathBuf};

pub fn local_app_data() -> io::Result<PathBuf> {
    folder("LocalAppData")
}

pub fn startup() -> io::Result<PathBuf> {
    folder("Startup")
}

pub fn folder(name: &str) -> io::Result<PathBuf> {
    // Temp from the environment is a discovery hint only.
    if name == "Temp" {
        return Ok(env::temp_dir());
    }
    #[cfg(windows)]
    {
        shell_folder(name)
    }
    #[cfg(not(windows))]
    {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Inject a synthetic profile without modifying process-wide environment variables.
pub fn for_profile(profile: &std::path::Path, name: &str) -> io::Result<PathBuf> {
    if !profile.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let suffix = match name {
        "Profile" => return Ok(profile.into()),
        "LocalAppData" => r"AppData\Local",
        "RoamingAppData" => r"AppData\Roaming",
        "Temp" => r"AppData\Local\Temp",
        "Recent" => r"AppData\Roaming\Microsoft\Windows\Recent",
        "Startup" => r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
        "Desktop" | "Downloads" => name,
        _ => return Err(io::ErrorKind::NotFound.into()),
    };
    Ok(profile.join(suffix))
}

pub(crate) fn roots() -> Vec<(String, String)> {
    [
        "Profile",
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

#[cfg(test)]
#[test]
fn custom_profile() {
    let root = std::env::temp_dir().join("profile");
    assert_eq!(
        for_profile(&root, "LocalAppData").unwrap(),
        root.join(r"AppData\Local")
    );
    assert!(
        for_profile(&root, "Startup")
            .unwrap()
            .ends_with(r"Programs\Startup")
    );
    assert!(for_profile(&root, "CommonStartup").is_err());
}

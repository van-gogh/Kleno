// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use kleno_domain::FileProof;

pub struct AppProof {
    pub app: InstalledApp,
    pub hive: &'static str,
    pub view: u32,
    pub key: String,
    pub scope: &'static str,
    pub sid: Option<String>,
    pub code: String,
    pub status: &'static str,
    pub exe: String,
    pub directory: Option<FileProof>,
    pub uninstaller: Option<FileProof>,
    pub user_msi: bool,
    pub complete: bool,
}

#[cfg(windows)]
fn unique_user_msi(r: &Record, sid: &str) -> bool {
    use windows::{
        Win32::{Foundation::ERROR_NO_MORE_ITEMS, System::ApplicationInstallationAndServicing::*},
        core::{HSTRING, PCWSTR, PWSTR},
    };
    if r.status != "msi" || r.code.is_empty() {
        return false;
    }
    let mut code = [0u16; 39];
    let mut user = [0u16; 256];
    let mut n = user.len() as u32;
    let product = HSTRING::from(&r.code);
    let mut context = MSIINSTALLCONTEXT_NONE;
    // SAFETY: Fixed product and local user context. Both caller-owned UTF-16 buffers
    // and lengths match the MSI enumeration contract. No install or repair API.
    unsafe {
        if MsiEnumProductsExW(
            &product,
            PCWSTR::null(),
            MSIINSTALLCONTEXT_ALL.0 as u32,
            0,
            Some(&mut code),
            Some(&mut context),
            PWSTR(user.as_mut_ptr()),
            Some(&mut n),
        ) != 0
            || context != MSIINSTALLCONTEXT_USERUNMANAGED
            || n as usize >= user.len()
            || String::from_utf16(&user[..n as usize]).ok().as_deref() != Some(sid)
            || String::from_utf16(&code[..38]).ok().as_deref() != Some(r.code.as_str())
            || MsiEnumProductsExW(
                &product,
                PCWSTR::null(),
                MSIINSTALLCONTEXT_ALL.0 as u32,
                1,
                Some(&mut code),
                None,
                PWSTR::null(),
                None,
            ) != ERROR_NO_MORE_ITEMS.0
        {
            return false;
        }
        for (field, expected) in [
            (INSTALLPROPERTY_VERSIONSTRING, r.app.version.as_deref()),
            (
                INSTALLPROPERTY_INSTALLLOCATION,
                r.app.install_location.as_deref(),
            ),
        ] {
            let Some(expected) = expected.filter(|s| !s.is_empty()) else {
                return false;
            };
            let mut buf = vec![0u16; 32768];
            let mut len = buf.len() as u32;
            if MsiGetProductInfoExW(
                &product,
                PCWSTR::null(),
                context,
                field,
                PWSTR(buf.as_mut_ptr()),
                Some(&mut len),
            ) != 0
                || len as usize >= buf.len()
                || !String::from_utf16(&buf[..len as usize]).is_ok_and(|v| {
                    v.trim_end_matches('\\')
                        .eq_ignore_ascii_case(expected.trim_end_matches('\\'))
                })
            {
                return false;
            }
        }
    }
    true
}

fn capture(r: Record, sid: Option<String>, complete: bool) -> AppProof {
    let key = r.app.id.0.clone();
    let (hive, view, scope) = if r.status == "store" {
        ("Store", 0, "store")
    } else if key.starts_with("HKLM") {
        (
            "HKLM",
            if key.starts_with("HKLM32") { 32 } else { 64 },
            "machine",
        )
    } else {
        ("HKCU", 64, "user")
    };
    let sid = sid.filter(|_| scope == "user");
    let directory = r
        .app
        .install_location
        .as_deref()
        .and_then(|path| crate::fs::file_proof(path.trim_end_matches('\\')).ok())
        .filter(|p| p.attributes & 16 != 0);
    #[cfg(windows)]
    let user_msi =
        complete && directory.is_some() && sid.as_ref().is_some_and(|s| unique_user_msi(&r, s));
    #[cfg(not(windows))]
    let user_msi = false;
    let uninstaller = if r.status == "verified" {
        crate::fs::file_proof(&r.exe).ok()
    } else {
        None
    };
    AppProof {
        app: r.app,
        hive,
        view,
        key,
        scope,
        sid,
        code: r.code,
        status: r.status,
        exe: r.exe,
        directory,
        uninstaller,
        user_msi,
        complete,
    }
}

pub fn inventory() -> Vec<AppProof> {
    let (rows, complete) = records();
    #[cfg(windows)]
    let sid = crate::registry::current_sid().ok();
    #[cfg(not(windows))]
    let sid = None;
    rows.into_iter()
        .map(|r| capture(r, sid.clone(), complete))
        .collect()
}

#[test]
fn capture_preserves_machine_view_and_product() {
    let code = "{12345678-0000-1234-ABCD-123456789012}";
    let r = registered(
        &format!(r"HKLM32\{code}"),
        vec![
            ("DisplayName".into(), "Test".into()),
            ("WindowsInstaller".into(), "1".into()),
        ],
    )
    .unwrap();
    let p = capture(r, Some("S-1".into()), false);
    assert_eq!(
        (p.hive, p.view, p.scope, p.sid),
        ("HKLM", 32, "machine", None)
    );
    assert_eq!(p.code, code);
    assert!(!p.user_msi);
}

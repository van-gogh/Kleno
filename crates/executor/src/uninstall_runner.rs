// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{Error, Request, Result};
use kleno_domain::Reversibility;

/// Backend catalog only. The digest pins the entire approved Authenticode-signed
/// executable including its signature, not a publisher name from the registry.
pub enum Template<'a> {
    Msi {
        product: &'a str,
    },
    Vendor {
        exe: &'a str,
        signed_sha256: [u8; 32],
    },
}

fn arguments<'a>(dir: &str, template: &Template<'a>) -> Result<Vec<&'a str>> {
    match template {
        Template::Msi { product } => {
            if product.len() != 38
                || !product.bytes().enumerate().all(|(n, c)| match n {
                    0 => c == b'{',
                    37 => c == b'}',
                    9 | 14 | 19 | 24 => c == b'-',
                    _ => c.is_ascii_hexdigit(),
                })
            {
                return Err(Error::Denied);
            }
            Ok(vec!["/x", product, "/norestart"])
        }
        Template::Vendor { exe, .. } => {
            let lower = exe.to_ascii_lowercase();
            if exe.get(1..3) != Some(":\\")
                || !exe.as_bytes()[0].is_ascii_alphabetic()
                || exe[3..].split('\\').any(|p| {
                    p.is_empty()
                        || p.ends_with([' ', '.'])
                        || p.contains([':', '/', '"', '\0', '~'])
                })
                || lower.contains(".vhdx")
                || exe.rsplit_once('\\').map(|(d, _)| d) != Some(dir)
                || !matches!(
                    lower.rsplit('\\').next(),
                    Some("uninstall.exe" | "unins000.exe" | "uninstaller.exe")
                )
            {
                return Err(Error::Denied);
            }
            Ok(vec![])
        }
    }
}

pub fn run(req: &Request, template: &Template) -> Result<i32> {
    let dir = req.check(Reversibility::InteractiveUninstaller)?;
    let args = arguments(dir, template)?;
    #[cfg(all(windows, feature = "full-write"))]
    {
        native::launch(template, &args)
    }
    #[cfg(not(all(windows, feature = "full-write")))]
    {
        let _ = args;
        Err(Error::ReadOnlyHostBlocked)
    }
}

#[cfg(all(windows, feature = "full-write"))]
mod native {
    use super::*;
    use std::{
        fs::{File, OpenOptions},
        io::Read,
        os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
        process::Command,
    };
    use windows::Win32::{
        Foundation::HANDLE,
        Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash},
        Storage::FileSystem::*,
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(buf: *mut u16, len: u32) -> u32;
        fn GetDriveTypeW(root: *const u16) -> u32;
    }

    fn pin(path: &str) -> Result<Vec<File>> {
        let root: Vec<_> = path[..3].encode_utf16().chain([0]).collect();
        // SAFETY: root is NUL-terminated and borrowed for this call only.
        if unsafe { GetDriveTypeW(root.as_ptr()) } != 3 {
            return Err(Error::Denied);
        }
        let mut pins = vec![];
        for end in path
            .match_indices('\\')
            .skip(1)
            .map(|(i, _)| i)
            .chain([path.len()])
        {
            let p = &path[..end];
            let file = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ.0)
                .custom_flags((FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS).0)
                .open(p)?;
            let mut buf = vec![0; 32768];
            // SAFETY: file owns the handle, synchronous API receives a live slice.
            let n = unsafe {
                GetFinalPathNameByHandleW(
                    HANDLE(file.as_raw_handle()),
                    &mut buf,
                    FILE_NAME_NORMALIZED,
                )
            } as usize;
            if n == 0
                || n >= buf.len()
                || String::from_utf16_lossy(&buf[..n]) != format!(r"\\?\{p}")
                || file.metadata()?.file_type().is_symlink()
            {
                return Err(Error::Denied);
            }
            use std::os::windows::fs::MetadataExt;
            if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
                return Err(Error::Denied);
            }
            pins.push(file);
        }
        Ok(pins)
    }
    // WinTrust bindings are not enabled in the frozen workspace manifest.
    fn verify_signature(path: &str, file: &File) -> Result<()> {
        use std::ffi::c_void;
        use windows::core::GUID;
        #[repr(C)]
        struct FileInfo {
            size: u32,
            path: *const u16,
            handle: HANDLE,
            subject: *const GUID,
        }
        #[repr(C)]
        struct TrustData {
            size: u32,
            policy: *mut c_void,
            sip: *mut c_void,
            ui: u32,
            revocation: u32,
            choice: u32,
            file: *const FileInfo,
            action: u32,
            state: HANDLE,
            url: *const u16,
            flags: u32,
            context: u32,
            settings: *mut c_void,
        }
        #[link(name = "wintrust")]
        unsafe extern "system" {
            fn WinVerifyTrust(hwnd: isize, policy: *const GUID, data: *mut TrustData) -> i32;
        }
        let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
        let subject = FileInfo {
            size: size_of::<FileInfo>() as _,
            path: wide.as_ptr(),
            handle: HANDLE(file.as_raw_handle()),
            subject: std::ptr::null(),
        };
        let policy = GUID::from_u128(0x00aac56b_cd44_11d0_8cc2_00c04fc295ee);
        // SAFETY: C layout contains only nullable raw pointers, integers and handles.
        // WTD_UI_NONE, WTD_CHOICE_FILE and cache-only retrieval, no state retained.
        let mut data: TrustData = unsafe { std::mem::zeroed() };
        data.size = size_of::<TrustData>() as _;
        data.ui = 2;
        data.choice = 1;
        data.file = &subject;
        data.flags = 0x1000;
        // SAFETY: file, path, policy and both C records live through verification.
        if unsafe { WinVerifyTrust(-1, &policy, &mut data) } != 0 {
            return Err(Error::Denied);
        }
        Ok(())
    }
    pub(super) fn launch(template: &Template, args: &[&str]) -> Result<i32> {
        if crate::elevated_gate::account()?.1 {
            return Err(Error::Denied);
        }
        let mut buf = [0; 260];
        // SAFETY: fixed UTF-16 output slice stays live through the system call.
        let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as _) } as usize;
        if n == 0 || n >= buf.len() {
            return Err(Error::Denied);
        }
        let system = String::from_utf16_lossy(&buf[..n]);
        let msi = format!(r"{system}\msiexec.exe");
        let exe = match template {
            Template::Msi { .. } => msi.as_str(),
            Template::Vendor { exe, .. } => *exe,
        };
        let mut pins = pin(exe)?;
        verify_signature(exe, pins.last().ok_or(Error::Denied)?)?;
        if let Template::Vendor { signed_sha256, .. } = template {
            let f = pins.last_mut().ok_or(Error::Denied)?;
            if f.metadata()?.len() > u32::MAX as u64 {
                return Err(Error::Denied);
            }
            let mut data = vec![];
            f.read_to_end(&mut data)?;
            let mut digest = [0; 32];
            // SAFETY: system pseudo-handle, input and output slices live for this call.
            unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, &data, &mut digest).ok()? }
            if &digest != signed_sha256 {
                return Err(Error::Denied);
            }
        }
        Command::new(exe)
            .current_dir(system)
            .args(args)
            .status()?
            .code()
            .ok_or(Error::Conflict)
    }
}

#[test]
fn no_shell_or_silent_variants() {
    let guid = "{12345678-1234-1234-1234-123456789ABC}";
    assert_eq!(
        arguments("", &Template::Msi { product: guid }).unwrap(),
        ["/x", guid, "/norestart"]
    );
    for product in [
        "wsl --unregister linux",
        "/quiet",
        "x.vhdx",
        "{12345678-1234-1234-1234-123456789ABZ}",
    ] {
        assert!(arguments("", &Template::Msi { product }).is_err())
    }
    for exe in [
        r"D:\App\uninstall.exe /S",
        r"D:\App\wsl.exe",
        r"\\server\App\uninstall.exe",
        r"D:\App\disk.vhdx",
        r"D:\App\..\uninstall.exe",
    ] {
        assert!(
            arguments(
                r"D:\App",
                &Template::Vendor {
                    exe,
                    signed_sha256: [1; 32]
                }
            )
            .is_err()
        );
    }
    assert!(
        arguments(
            r"D:\App",
            &Template::Vendor {
                exe: r"D:\App\uninstall.exe",
                signed_sha256: [1; 32]
            }
        )
        .unwrap()
        .is_empty()
    );
}

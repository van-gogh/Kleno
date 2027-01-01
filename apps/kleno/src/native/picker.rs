// SPDX-License-Identifier: GPL-3.0-or-later
use windows::Win32::{Foundation::HWND, System::Com::*, UI::Shell::*};
pub(crate) fn pick(protect: bool) -> Result<Option<String>, ()> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{IDNO, IDYES, MB_YESNOCANCEL};
    let directory = if protect {
        match super::confirm::ask("选择保护对象。是 = 文件夹，否 = 文件。", MB_YESNOCANCEL)
        {
            IDYES => true,
            IDNO => false,
            _ => return Ok(None),
        }
    } else {
        true
    };
    std::thread::spawn(move || dialog(directory))
        .join()
        .map_err(|_| ())?
        .map_err(|_| ())
}
fn dialog(directory: bool) -> windows::core::Result<Option<String>> {
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            // SAFETY: balances this thread's successful initialization.
            unsafe { CoUninitialize() }
        }
    }
    // SAFETY: interfaces are scoped to the STA. Copy the Shell string before freeing it.
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        let _apt = Apartment;
        let d: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)?;
        let mut opts = FOS_FORCEFILESYSTEM
            | FOS_PATHMUSTEXIST
            | FOS_FILEMUSTEXIST
            | FOS_DONTADDTORECENT
            | FOS_NOCHANGEDIR
            | FOS_NODEREFERENCELINKS;
        if directory {
            opts |= FOS_PICKFOLDERS
        }
        d.SetOptions(opts)?;
        if let Err(e) = d.Show(HWND::default()) {
            if e.code().0 as u32 == 0x800704c7 {
                return Ok(None);
            }
            return Err(e);
        }
        let path = d.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
        let s = path.to_string();
        CoTaskMemFree(Some(path.0.cast()));
        Ok(Some(s?))
    }
}

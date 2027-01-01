// SPDX-License-Identifier: GPL-3.0-or-later
use windows_sys::Win32::UI::WindowsAndMessaging::*;
pub(crate) fn ask(text: &str, style: u32) -> i32 {
    let buf: Vec<_> = text.encode_utf16().chain([0]).collect();
    // SAFETY: both terminated strings remain valid for this synchronous call.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            buf.as_ptr(),
            windows_sys::core::w!("Kleno · 安全确认"),
            style | MB_ICONWARNING | MB_DEFBUTTON2,
        )
    }
}
#[cfg(test)]
pub(crate) static ANSWER: std::sync::Mutex<Option<bool>> = std::sync::Mutex::new(None);
pub(crate) fn confirm(text: &str) -> bool {
    #[cfg(test)]
    {
        let _ = text;
        ANSWER.lock().unwrap().take().unwrap_or(false)
    }
    #[cfg(not(test))]
    {
        !text.contains('\0') && ask(text, MB_OKCANCEL) == IDOK
    }
}
#[test]
fn confirmation_is_single_use() {
    *ANSWER.lock().unwrap() = Some(true);
    assert!(confirm("test"));
    assert!(!confirm("test"));
}

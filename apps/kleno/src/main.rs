// SPDX-License-Identifier: GPL-3.0-or-later
#![windows_subsystem = "windows"]

use std::ptr::null_mut;
use tauri::{WebviewWindowBuilder, webview::NewWindowResponse};
use windows_sys::Win32::{
    Foundation::CloseHandle,
    Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
    System::Threading::{GetCurrentProcess, OpenProcessToken},
    UI::WindowsAndMessaging::{MB_ICONWARNING, MB_OK, MessageBoxW},
};

fn elevated() -> Option<bool> {
    let mut token = null_mut();
    // SAFETY: The current process pseudo-handle is valid and token is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned = 0;
    let size = size_of::<TOKEN_ELEVATION>() as u32;
    // SAFETY: This query receives a correctly sized, aligned buffer and an owned handle.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast(),
            size,
            &mut returned,
        )
    };
    // SAFETY: OpenProcessToken succeeded. This closes its only owned handle once.
    unsafe { CloseHandle(token) };
    (ok != 0 && returned == size).then_some(elevation.TokenIsElevated != 0)
}

fn warn(text: &str) {
    let message: Vec<_> = text.encode_utf16().chain([0]).collect();
    // SAFETY: Both UTF-16 buffers are terminated and live until the dialog returns.
    unsafe {
        MessageBoxW(
            null_mut(),
            message.as_ptr(),
            windows_sys::core::w!("Kleno"),
            MB_OK | MB_ICONWARNING,
        );
    }
}

fn may_start(token: Option<bool>) -> bool {
    token == Some(false)
}

fn main() {
    if !may_start(elevated()) {
        return warn("无法确认普通用户权限或当前进程已提升。请以普通权限启动 Kleno。");
    }
    if !matches!(tauri::webview_version(), Ok(v) if !v.trim().is_empty()) {
        return warn("无法检测到 Microsoft Edge WebView2 Runtime。请手动安装或修复后重试。");
    }

    // --readonly and any unknown arguments may only restrict this launch.
    let host = kleno_app::Host::new(std::env::args_os().nth(1).is_some());
    let page = host.clone();
    let result = tauri::Builder::default()
        .invoke_handler(host.handler())
        .on_page_load(move |_, payload| {
            if payload.event() == tauri::webview::PageLoadEvent::Started {
                page.reload()
            }
        })
        .on_window_event(move |w, e| host.window(w, e))
        .setup(|app| {
            WebviewWindowBuilder::from_config(app, &app.config().app.windows[0])?
                .on_navigation(|url| {
                    let origin = url.origin().ascii_serialization();
                    if cfg!(feature = "custom-protocol") {
                        origin == "http://tauri.localhost"
                    } else {
                        origin == "http://127.0.0.1:1420"
                    }
                })
                .on_new_window(|_, _| NewWindowResponse::Deny)
                .build()?;
            Ok(())
        })
        .run(tauri::generate_context!());
    if result.is_err() {
        warn("Kleno 启动失败，请检查 WebView2 环境。");
    }
}

#[test]
fn gate_before_webview() {
    assert!(!may_start(None) && !may_start(Some(true)) && may_start(Some(false)));
    if std::env::var("GITHUB_JOB").as_deref() == Ok("guest") {
        assert_eq!(elevated(), Some(true));
    }
}

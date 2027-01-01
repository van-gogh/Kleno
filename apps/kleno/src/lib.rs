// SPDX-License-Identifier: GPL-3.0-or-later
#[cfg(all(feature = "readonly-host", feature = "full-write"))]
compile_error!("readonly-host and full-write are mutually exclusive");
#[cfg(not(any(feature = "readonly-host", feature = "full-write")))]
compile_error!("Select readonly-host or full-write");

mod commands;

pub fn read_commands<R: tauri::Runtime>()
-> impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
        commands::get_app_info,
        commands::scan_clean,
        commands::scan_uninstall,
        commands::scan_disk,
        commands::get_monitor_snapshot,
        commands::query_file_locks,
        commands::scan_startup,
        commands::get_notices
    ]
}

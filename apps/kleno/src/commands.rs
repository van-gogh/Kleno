// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::*;
use kleno_providers::{clean, disk, monitor, startup, uninstall};
use kleno_win_read::{fs::WindowsFs, pdh::PdhSource, registry::WindowsRegistry};
use std::sync::atomic::{AtomicU32, Ordering};

fn next_generation() -> ScanGeneration {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    ScanGeneration(NEXT.fetch_add(1, Ordering::Relaxed))
}

#[tauri::command]
pub fn get_app_info() -> AppInfo {
    AppInfo {
        name: "Kleno".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        read_only: true,
    }
}

#[tauri::command]
pub fn scan_clean() -> CleanScanSnapshot {
    clean::scan(next_generation(), &WindowsFs)
}

#[tauri::command]
pub fn scan_uninstall() -> UninstallScanSnapshot {
    uninstall::scan(next_generation(), &WindowsFs, &WindowsRegistry)
}

#[tauri::command]
pub fn scan_disk() -> DiskScanSnapshot {
    disk::scan(next_generation(), &WindowsFs)
}

#[tauri::command]
pub fn get_monitor_snapshot() -> MonitorSnapshot {
    monitor::snapshot(&PdhSource)
}

#[tauri::command]
pub fn query_file_locks(id: CandidateId) -> Vec<FileLockHolder> {
    monitor::query_file_locks(&id)
}

#[tauri::command]
pub fn scan_startup() -> StartupScanSnapshot {
    startup::scan(next_generation(), &WindowsFs, &WindowsRegistry)
}

#[tauri::command]
pub fn get_notices() -> &'static str {
    include_str!("../../../THIRD_PARTY_NOTICES.md")
}

// SPDX-License-Identifier: GPL-3.0-or-later
use kleno_domain::*;
use kleno_providers::{clean, disk, monitor, startup, uninstall};
use kleno_win_read::{
    fs::WindowsFs, known_folders, pdh::PdhSource, registry::WindowsRegistry, restart_manager,
};
use std::{
    collections::HashMap,
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicU32, Ordering},
    },
};

#[derive(Default)]
struct Catalog {
    generation: ScanGeneration,
    files: HashMap<CandidateId, String>,
}

impl Catalog {
    fn replace(&mut self, scan: &CleanScanSnapshot) {
        if scan.generation.0 < self.generation.0 {
            return;
        }
        self.generation = scan.generation;
        self.files = scan
            .candidates
            .iter()
            .filter(|c| !c.size.is_reparse_point && !c.size.is_cloud_placeholder)
            .map(|c| (c.id.clone(), c.display_path.clone()))
            .collect();
    }
}

static CLEAN: LazyLock<Mutex<Catalog>> = LazyLock::new(Default::default);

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
        mode: WriteMode::ReadOnlyBuild,
        allowed_actions: Default::default(),
        blocked_reasons: vec!["当前版本仅支持只读操作".into()],
        policy_revision: 0,
        temp_age_days: DEFAULT_TEMP_AGE_DAYS,
    }
}

#[tauri::command(async)]
pub fn scan_clean() -> CleanScanSnapshot {
    let fs = WindowsFs;
    let scan = clean::scan(next_generation(), &fs, known_folders::folder);
    CLEAN
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .replace(&scan);
    scan
}

#[tauri::command(async)]
pub fn scan_uninstall() -> UninstallScanSnapshot {
    let fs = WindowsFs;
    uninstall::scan(next_generation(), &fs, &WindowsRegistry)
}

#[tauri::command(async)]
pub fn scan_disk() -> DiskScanSnapshot {
    let fs = WindowsFs;
    let report = disk::scan_report(next_generation(), &fs);
    #[cfg(test)]
    println!(
        "smoke disk permission_skips={} reparse_skips={}",
        report.permission_skips, report.reparse_skips
    );
    report.snapshot
}

#[tauri::command(async)]
pub fn get_monitor_snapshot() -> MonitorSnapshot {
    monitor::snapshot(&PdhSource)
}

#[tauri::command(async)]
pub fn query_file_locks(id: CandidateId) -> Result<Vec<FileLockHolder>, &'static str> {
    let path = CLEAN
        .lock()
        .map_err(|_| "catalog unavailable")?
        .files
        .get(&id)
        .cloned()
        .ok_or("unknown or expired candidate")?;
    restart_manager::query_mapped_file(&path).map_err(|_| "file query failed")
}

#[tauri::command(async)]
pub fn scan_startup() -> StartupScanSnapshot {
    let fs = WindowsFs;
    startup::scan(next_generation(), &fs, &WindowsRegistry)
}

#[tauri::command]
pub fn get_notices() -> &'static str {
    include_str!("../../../THIRD_PARTY_NOTICES.md")
}

#[cfg(test)]
mod tests;

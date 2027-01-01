// SPDX-License-Identifier: GPL-3.0-or-later
fn main() {
    use tauri_build::{AppManifest, Attributes};
    const COMMANDS: &[&str] = &[
        "get_app_info",
        "scan_clean",
        "scan_uninstall",
        "scan_disk",
        "get_monitor_snapshot",
        "query_file_locks",
        "scan_startup",
        "get_notices",
        "get_license",
        "get_settings",
        "list_quarantine",
        "list_backups",
        "list_audit",
        "save_settings",
        "reset_settings",
        "pick_vault_root",
        "pick_backup_root",
        "pick_protected_path",
        "build_plan",
        "plan_restore",
        "plan_purge",
        "plan_rollback",
        "ack_high_risk",
        "execute_plan",
        "get_execution",
        "cancel_plan",
        "reveal_in_explorer",
        "request_exit_read_only_next_launch",
    ];
    tauri_build::try_build(Attributes::new().app_manifest(AppManifest::new().commands(COMMANDS)))
        .expect("Kleno ACL");
}

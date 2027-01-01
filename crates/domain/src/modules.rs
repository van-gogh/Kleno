// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{
    AllowedActionSet, CandidateId, CandidateItem, DEFAULT_TEMP_AGE_DAYS, RiskLevel, ScanGeneration,
    SizeMetrics, StartupControlState, WriteMode,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub name: String,
    pub version: String,
    pub read_only: bool,
    #[serde(default)]
    pub mode: WriteMode,
    #[serde(default)]
    pub allowed_actions: AllowedActionSet,
    #[serde(default)]
    pub blocked_reasons: Vec<String>,
    #[serde(default)]
    pub policy_revision: u32,
    #[serde(default = "default_temp_age")]
    pub temp_age_days: u16,
}

fn default_temp_age() -> u16 {
    DEFAULT_TEMP_AGE_DAYS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanCategorySummary {
    pub id: String,
    pub title: String,
    pub candidate_ids: Vec<CandidateId>,
    pub reclaimable_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CleanScanSnapshot {
    pub generation: ScanGeneration,
    pub categories: Vec<CleanCategorySummary>,
    pub candidates: Vec<CandidateItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Copy)]
#[serde(rename_all = "camelCase")]
pub enum AppInstallSource {
    Win32Registry,
    Msi,
    StoreMsix,
    Unregistered,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Copy)]
#[serde(rename_all = "camelCase")]
pub enum WslClassification {
    None,
    Feature,
    DistroData,
    OrphanedShortcut,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledApp {
    pub id: CandidateId,
    pub name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub install_location: Option<String>,
    pub source: AppInstallSource,
    pub wsl: WslClassification,
    pub size: SizeMetrics,
    pub requires_admin: bool,
    pub protected_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallLeftover {
    pub app_id: CandidateId,
    pub candidate: CandidateItem,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UninstallScanSnapshot {
    pub generation: ScanGeneration,
    pub apps: Vec<InstalledApp>,
    pub leftovers: Vec<UninstallLeftover>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskNode {
    pub id: CandidateId,
    pub parent_id: Option<CandidateId>,
    pub name: String,
    pub path: String,
    pub is_directory: bool,
    #[serde(default)]
    pub can_reveal: bool,
    pub size: SizeMetrics,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TreemapRectItem {
    pub id: CandidateId,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub color: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DiskScanSnapshot {
    pub generation: ScanGeneration,
    pub nodes: Vec<DiskNode>,
    pub rects: Vec<TreemapRectItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryPoint {
    pub timestamp_ms: u64,
    pub cpu_percent: f64,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub disk_read_bytes_per_sec: u64,
    pub disk_write_bytes_per_sec: u64,
    pub network_rx_bytes_per_sec: u64,
    pub network_tx_bytes_per_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessItem {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f64,
    pub memory_bytes: u64,
    pub executable_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct MonitorSnapshot {
    pub samples: Vec<TelemetryPoint>,
    pub processes: Vec<ProcessItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileLockHolder {
    pub pid: u32,
    pub process_name: String,
    pub service_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Copy)]
#[serde(rename_all = "camelCase")]
pub enum StartupSource {
    HkcuRun,
    HklmRun,
    StartupFolder,
    ScheduledTask,
    StoreTask,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupItem {
    pub id: CandidateId,
    pub name: String,
    pub source: StartupSource,
    pub enabled: bool,
    #[serde(default)]
    pub control_state: StartupControlState,
    #[serde(default)]
    pub backup_id: Option<String>,
    #[serde(default)]
    pub can_toggle: bool,
    pub publisher: Option<String>,
    pub display_command: String,
    pub requires_admin: bool,
    pub protected_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OptimizeSuggestion {
    #[serde(default)]
    pub target_ids: Vec<CandidateId>,
    pub id: CandidateId,
    pub title: String,
    pub description: String,
    pub risk: RiskLevel,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct StartupScanSnapshot {
    pub generation: ScanGeneration,
    pub items: Vec<StartupItem>,
    pub suggestions: Vec<OptimizeSuggestion>,
}

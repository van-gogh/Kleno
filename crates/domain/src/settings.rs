// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{AppInstallSource, CandidateId, ScanGeneration};
use serde::{Deserialize, Serialize};

pub const DEFAULT_TEMP_AGE_DAYS: u16 = 7;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash)]
#[serde(rename_all = "camelCase")]
pub enum UiDensity {
    Comfortable,
    Compact,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash)]
#[serde(rename_all = "camelCase")]
pub enum MotionPreference {
    System,
    Reduce,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash)]
#[serde(rename_all = "camelCase")]
pub enum CloseBehavior {
    Exit,
    Minimize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash)]
#[serde(rename_all = "camelCase")]
pub enum StartTab {
    Clean,
    Software,
    Optimize,
    Disk,
    Monitor,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GeneralSettings {
    pub start_tab: StartTab,
    pub density: UiDensity,
    pub motion: MotionPreference,
    pub read_only: bool,
    pub close_behavior: CloseBehavior,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VolumeVaultOverride {
    pub volume_guid: String,
    pub store_id: CandidateId,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuarantineSettings {
    pub volume_overrides: Vec<VolumeVaultOverride>,
    pub limit_mib: u32,
    pub remind_at_percent: u8,
    pub retention_days: u16,
    pub reminders: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash)]
#[serde(rename_all = "camelCase")]
pub enum ProtectedPathKind {
    File,
    Directory,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtectedPathRecord {
    pub id: CandidateId,
    pub kind: ProtectedPathKind,
    pub canonical_path: String,
    pub volume_guid: String,
    pub file_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtectedAppRecord {
    pub id: CandidateId,
    pub source: AppInstallSource,
    pub identity: String,
    pub scope: String,
    pub verified_roots: Vec<String>,
    pub exe_identity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtectionSettings {
    pub paths: Vec<ProtectedPathRecord>,
    pub apps: Vec<ProtectedAppRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScanSettings {
    pub temp_age_days: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupSettings {
    pub root: CandidateId,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditSettings {
    pub max_files: u8,
    pub file_mib: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettingsV1 {
    pub schema_version: u32,
    pub revision: u32,
    pub general: GeneralSettings,
    pub quarantine: QuarantineSettings,
    pub protection: ProtectionSettings,
    pub scan: ScanSettings,
    pub backup: BackupSettings,
    pub audit: AuditSettings,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash)]
#[serde(rename_all = "camelCase")]
pub enum SettingsCorruptionState {
    Healthy,
    Corrupt,
    UnsupportedVersion,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PickedLocationView {
    pub id: CandidateId,
    pub label: String,
    pub volume_label: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtectedItemView {
    pub id: CandidateId,
    pub label: String,
    pub scope: String,
    pub invalid_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoreView {
    pub id: CandidateId,
    pub label: String,
    pub volume_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettingsView {
    pub revision: u32,
    pub general: GeneralSettings,
    pub scan: ScanSettings,
    pub audit: AuditSettings,
    pub vaults: Vec<StoreView>,
    pub limit_mib: u32,
    pub remind_at_percent: u8,
    pub retention_days: u16,
    pub reminders: bool,
    pub backup_root: StoreView,
    pub protected_paths: Vec<ProtectedItemView>,
    pub protected_apps: Vec<ProtectedItemView>,
    pub corruption: SettingsCorruptionState,
    pub invalidated_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ItemRef {
    pub id: CandidateId,
    pub generation: ScanGeneration,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettingsPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_tab: Option<StartTab>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub density: Option<UiDensity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub motion: Option<MotionPreference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub close_behavior: Option<CloseBehavior>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temp_age_days: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_mib: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remind_at_percent: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention_days: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reminders: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<AuditSettings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub add_vault_roots: Option<Vec<CandidateId>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remove_vault_roots: Option<Vec<CandidateId>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_root: Option<CandidateId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub add_paths: Option<Vec<CandidateId>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remove_paths: Option<Vec<CandidateId>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub add_apps: Option<Vec<ItemRef>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remove_apps: Option<Vec<CandidateId>>,
}

// Defaults apply only to first use or an explicitly confirmed reset.
// Missing fields in a persisted settings document are errors.
impl Default for SettingsV1 {
    fn default() -> Self {
        Self {
            schema_version: 1,
            revision: 1,
            general: GeneralSettings {
                start_tab: StartTab::Clean,
                density: UiDensity::Comfortable,
                motion: MotionPreference::System,
                read_only: false,
                close_behavior: CloseBehavior::Exit,
            },
            quarantine: QuarantineSettings {
                volume_overrides: vec![],
                limit_mib: 2048,
                remind_at_percent: 80,
                retention_days: 14,
                reminders: true,
            },
            protection: ProtectionSettings::default(),
            scan: ScanSettings {
                temp_age_days: DEFAULT_TEMP_AGE_DAYS,
            },
            backup: BackupSettings {
                root: CandidateId("local".into()),
            },
            audit: AuditSettings {
                max_files: 5,
                file_mib: 4,
            },
        }
    }
}

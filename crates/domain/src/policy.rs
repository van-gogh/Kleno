// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{ProtectionSettings, VolumeVaultOverride};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash, Default)]
#[serde(rename_all = "camelCase")]
pub enum WriteMode {
    #[default]
    ReadOnlyBuild,
    ReadOnlyCli,
    ReadOnlyDev,
    ReadOnlyCorrupt,
    ReadOnlyPreference,
    FullWriteUser,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum ActionKind {
    QuarantineIsolate,
    QuarantineRestore,
    QuarantinePurge,
    StartupRunToggle,
    StartupLinkToggle,
    StartupTaskToggle,
    UninstallInteractive,
    RevealInExplorer,
    SettingsSave,
}

pub type AllowedActionSet = BTreeSet<ActionKind>;

/// Backend-only effective policy. A missing cutoff never authorizes a temp file.
#[derive(Debug, Clone)]
pub struct PolicySnapshot {
    pub revision: u32,
    pub mode: WriteMode,
    pub allowed_actions: AllowedActionSet,
    pub rule_set: String,
    pub known_roots: Vec<PathBuf>,
    pub protected_roots: Vec<PathBuf>,
    pub protection: ProtectionSettings,
    pub wsl_roots: Vec<PathBuf>,
    pub temp_cutoff_ms: Option<u64>,
    pub vaults: Vec<VolumeVaultOverride>,
    pub quota_bytes: u64,
}

// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{CandidateId, ScanGeneration};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Captured during the scan. Never deserialize filesystem evidence from IPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileProof {
    pub volume_guid: String,
    pub volume_serial: u64,
    pub file_id: [u8; 16],
    pub final_path: PathBuf,
    pub parent_id: [u8; 16],
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub modified_filetime: u64,
    pub link_count: u32,
    pub attributes: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash, Default)]
#[serde(rename_all = "camelCase")]
pub enum StartupControlState {
    Configured,
    DisabledByKleno,
    TaskEnabled,
    TaskDisabled,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash)]
#[serde(rename_all = "camelCase")]
pub enum StartupProofKind {
    Run,
    Link,
    Task,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash)]
#[serde(rename_all = "camelCase")]
pub enum RevealSource {
    Disk,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevealTarget {
    pub source: RevealSource,
    pub generation: ScanGeneration,
    pub id: CandidateId,
}

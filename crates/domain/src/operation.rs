// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{
    ActionKind, CandidateId, PlanVersion, RiskLevel, ScanGeneration, StartupProofKind, WriteMode,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash)]
#[serde(rename_all = "camelCase")]
pub enum OperationFamily {
    Regular,
    HighRisk,
    Uninstall,
    Restore,
    Purge,
    Rollback,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlanReviewItem {
    pub id: CandidateId,
    pub action: ActionKind,
    pub label: String,
    pub risk: RiskLevel,
    pub reversible: bool,
    pub allocated_bytes: u64,
    pub blocked_reason: Option<String>,
    pub requires_ack: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlanReviewTotals {
    pub count: u32,
    pub allocated_bytes: u64,
    pub reclaimable_bytes: u64,
    pub immediate_release_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlanReview {
    pub generation: ScanGeneration,
    pub plan_version: PlanVersion,
    pub family: OperationFamily,
    pub items: Vec<PlanReviewItem>,
    pub totals: PlanReviewTotals,
    pub warnings: Vec<String>,
    pub expires_at_ms: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HighRiskAckTokenView {
    pub id: CandidateId,
    pub token: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash)]
#[serde(rename_all = "camelCase")]
pub enum ExecutionPhase {
    Draft,
    AwaitingAck,
    Running,
    Completed,
    Partial,
    Cancelled,
    NeedsReview,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash)]
#[serde(rename_all = "camelCase")]
pub enum ExecutionOutcomeKind {
    Succeeded,
    Skipped,
    Failed,
    Blocked,
    Cancelled,
    Unverified,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecutionResultItem {
    pub id: CandidateId,
    pub outcome: ExecutionOutcomeKind,
    pub message: String,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecutionReport {
    pub generation: ScanGeneration,
    pub plan_version: PlanVersion,
    pub phase: ExecutionPhase,
    pub total: u32,
    pub items: Vec<ExecutionResultItem>,
    pub batch_id: Option<CandidateId>,
    pub invalidated_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash)]
#[serde(rename_all = "camelCase")]
pub enum QuarantineState {
    Isolated,
    Restored,
    Purged,
    Pending,
    Conflict,
    Offline,
    NeedsReview,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuarantineEntryView {
    pub id: CandidateId,
    pub batch_id: CandidateId,
    pub original_path: String,
    pub volume_label: String,
    pub risk: RiskLevel,
    pub allocated_bytes: u64,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub state: QuarantineState,
    pub can_restore: bool,
    pub can_purge: bool,
    pub blocked_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuarantineBatchView {
    pub id: CandidateId,
    pub created_at_ms: u64,
    pub entries: Vec<QuarantineEntryView>,
    pub can_restore: bool,
    pub can_purge: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuarantineSummaryView {
    pub generation: ScanGeneration,
    pub batches: Vec<QuarantineBatchView>,
    pub all_id: Option<CandidateId>,
    pub expired_id: Option<CandidateId>,
    pub used_bytes: u64,
    pub limit_bytes: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistryBackupView {
    pub id: CandidateId,
    pub kind: StartupProofKind,
    pub label: String,
    pub created_at_ms: u64,
    pub can_rollback: bool,
    pub blocked_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupListView {
    pub generation: ScanGeneration,
    pub backups: Vec<RegistryBackupView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditEntryView {
    pub timestamp_ms: u64,
    pub batch_id: Option<CandidateId>,
    pub action: ActionKind,
    pub outcome: ExecutionOutcomeKind,
    pub count: u32,
    pub bytes: u64,
    pub reason_code: Option<String>,
    pub mode: WriteMode,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditQuery {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<ActionKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ExecutionOutcomeKind>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditPage {
    pub entries: Vec<AuditEntryView>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Copy, Hash)]
#[serde(rename_all = "camelCase")]
pub enum AppErrorCode {
    ReadOnly,
    Unsupported,
    Stale,
    Protected,
    AckRequired,
    Conflict,
    Busy,
    Quota,
    BackupFailed,
    NeedsReview,
    Cancelled,
    InvalidRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppErrorDto {
    pub code: AppErrorCode,
    pub retryable: bool,
    pub invalidated_sources: Vec<String>,
    pub action_hint: String,
}

pub use ExecutionOutcomeKind as ExecutionOutcome;

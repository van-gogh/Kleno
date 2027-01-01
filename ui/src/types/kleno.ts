// SPDX-License-Identifier: GPL-3.0-or-later
export type ScanGeneration = number

export type PlanVersion = number

export type CandidateId = string

export type ModuleKind = "clean" | "uninstall" | "disk" | "monitor" | "startup"

export type RiskLevel = "low" | "medium" | "high" | "protected"

export type Reversibility = "quarantine" | "registryBackup" | "interactiveUninstaller" | "readOnly"

export interface SizeMetrics {
  logicalBytes: number
  allocatedBytes: number
  reclaimableBytes: number
  hardLinkCount: number
  isCloudPlaceholder: boolean
  isReparsePoint: boolean
}

export interface CandidateItem {
  id: CandidateId
  module: ModuleKind
  displayName: string
  displayPath: string
  size: SizeMetrics
  risk: RiskLevel
  reversibility: Reversibility
  selected: boolean
  requiresAdmin: boolean
  protectedReason: string | null
  evidence: string[]
  ruleVersion: string
}

export interface ProtectionDecision {
  allowed: boolean
  reason: string | null
}

export interface DraftPlan {
  generation: ScanGeneration
  version: PlanVersion
  items: CandidateItem[]
}

export interface ConfirmedPlan {
  readonly generation: ScanGeneration
  readonly version: PlanVersion
  readonly items: readonly CandidateItem[]
}

export type ExecutionOutcome = ExecutionOutcomeKind

export interface ExecutionResultItem {
  id: CandidateId
  outcome: ExecutionOutcome
  message: string
  reclaimedBytes: number
}

export interface QuarantineEntry {
  id: CandidateId
  originalPath: string
  quarantinePath: string
  createdAtMs: number
  size: SizeMetrics
}

export interface RegistryBackupEntry {
  id: CandidateId
  keyPath: string
  valueName: string
  valueType: number
  valueData: number[]
  createdAtMs: number
}

export interface AppInfo {
  name: string
  version: string
  readOnly: boolean
  mode: WriteMode
  allowedActions: AllowedActionSet
  blockedReasons: string[]
  policyRevision: number
  tempAgeDays: number
}

export interface CleanCategorySummary {
  id: string
  title: string
  candidateIds: CandidateId[]
  reclaimableBytes: number
}

export interface CleanScanSnapshot {
  generation: ScanGeneration
  categories: CleanCategorySummary[]
  candidates: CandidateItem[]
}

export type AppInstallSource = "win32Registry" | "msi" | "storeMsix" | "unregistered"

export type WslClassification = "none" | "feature" | "distroData" | "orphanedShortcut"

export interface InstalledApp {
  id: CandidateId
  name: string
  publisher: string | null
  version: string | null
  installLocation: string | null
  source: AppInstallSource
  wsl: WslClassification
  size: SizeMetrics
  requiresAdmin: boolean
  protectedReason: string | null
}

export interface UninstallLeftover {
  appId: CandidateId
  candidate: CandidateItem
}

export interface UninstallScanSnapshot {
  generation: ScanGeneration
  apps: InstalledApp[]
  leftovers: UninstallLeftover[]
}

export interface DiskNode {
  id: CandidateId
  parentId: CandidateId | null
  name: string
  path: string
  isDirectory: boolean
  canReveal: boolean
  size: SizeMetrics
}

export interface TreemapRectItem {
  id: CandidateId
  x: number
  y: number
  width: number
  height: number
  color: string
}

export interface DiskScanSnapshot {
  generation: ScanGeneration
  nodes: DiskNode[]
  rects: TreemapRectItem[]
}

export interface TelemetryPoint {
  timestampMs: number
  cpuPercent: number
  memoryUsedBytes: number
  memoryTotalBytes: number
  diskReadBytesPerSec: number
  diskWriteBytesPerSec: number
  networkRxBytesPerSec: number
  networkTxBytesPerSec: number
}

export interface ProcessItem {
  pid: number
  name: string
  cpuPercent: number
  memoryBytes: number
  executablePath: string | null
}

export interface MonitorSnapshot {
  samples: TelemetryPoint[]
  processes: ProcessItem[]
}

export interface FileLockHolder {
  pid: number
  processName: string
  serviceName: string | null
}

export type StartupSource = "hkcuRun" | "hklmRun" | "startupFolder" | "scheduledTask" | "storeTask"

export interface StartupItem {
  id: CandidateId
  name: string
  source: StartupSource
  enabled: boolean
  controlState: StartupControlState
  backupId: string | null
  canToggle: boolean
  publisher: string | null
  displayCommand: string
  requiresAdmin: boolean
  protectedReason: string | null
}

export interface OptimizeSuggestion {
  targetIds: CandidateId[]
  id: CandidateId
  title: string
  description: string
  risk: RiskLevel
  evidence: string[]
}

export interface StartupScanSnapshot {
  generation: ScanGeneration
  items: StartupItem[]
  suggestions: OptimizeSuggestion[]
}

export type WriteMode = "readOnlyBuild" | "readOnlyCli" | "readOnlyDev" | "readOnlyCorrupt" | "readOnlyPreference" | "fullWriteUser"
export type ActionKind = "quarantineIsolate" | "quarantineRestore" | "quarantinePurge" | "startupRunToggle" | "startupLinkToggle" | "startupTaskToggle" | "uninstallInteractive" | "revealInExplorer" | "settingsSave"
export type AllowedActionSet = ActionKind[]

export type StartupControlState = "configured" | "disabledByKleno" | "taskEnabled" | "taskDisabled" | "unknown"
export type StartupProofKind = "run" | "link" | "task"
export type RevealSource = "disk"
export interface RevealTarget { source: RevealSource; generation: ScanGeneration; id: CandidateId }

export type UiDensity = "comfortable" | "compact"
export type MotionPreference = "system" | "reduce"
export type CloseBehavior = "exit" | "minimize"
export type StartTab = "clean" | "software" | "optimize" | "disk" | "monitor"
export interface GeneralSettings {
  startTab: StartTab
  density: UiDensity
  motion: MotionPreference
  readOnly: boolean
  closeBehavior: CloseBehavior
}
export interface VolumeVaultOverride { volumeGuid: string; storeId: CandidateId }
export interface QuarantineSettings { volumeOverrides: VolumeVaultOverride[]; limitMib: number; remindAtPercent: number; retentionDays: number; reminders: boolean }
export type ProtectedPathKind = "file" | "directory"
export interface ProtectedPathRecord { id: CandidateId; kind: ProtectedPathKind; canonicalPath: string; volumeGuid: string; fileId: string }
export interface ProtectedAppRecord { id: CandidateId; source: AppInstallSource; identity: string; scope: string; verifiedRoots: string[]; exeIdentity: string | null }
export interface ProtectionSettings { paths: ProtectedPathRecord[]; apps: ProtectedAppRecord[] }
export interface ScanSettings { tempAgeDays: number }
export interface BackupSettings { root: CandidateId }
export interface AuditSettings { maxFiles: number; fileMib: number }
export interface SettingsV1 { schemaVersion: number; revision: number; general: GeneralSettings; quarantine: QuarantineSettings; protection: ProtectionSettings; scan: ScanSettings; backup: BackupSettings; audit: AuditSettings }
export type SettingsCorruptionState = "healthy" | "corrupt" | "unsupportedVersion"
export interface PickedLocationView { id: CandidateId; label: string; volumeLabel: string; expiresAtMs: number }
export interface ProtectedItemView { id: CandidateId; label: string; scope: string; invalidReason: string | null }
export interface StoreView { id: CandidateId; label: string; volumeLabel: string }
export interface SettingsView {
  revision: number
  general: GeneralSettings
  scan: ScanSettings
  audit: AuditSettings
  vaults: StoreView[]
  limitMib: number
  remindAtPercent: number
  retentionDays: number
  reminders: boolean
  backupRoot: StoreView
  protectedPaths: ProtectedItemView[]
  protectedApps: ProtectedItemView[]
  corruption: SettingsCorruptionState
  invalidatedSources: string[]
}
export interface ItemRef { id: CandidateId; generation: ScanGeneration }
export interface SettingsPatch {
  startTab?: StartTab
  density?: UiDensity
  motion?: MotionPreference
  readOnly?: boolean
  closeBehavior?: CloseBehavior
  tempAgeDays?: number
  limitMib?: number
  remindAtPercent?: number
  retentionDays?: number
  reminders?: boolean
  audit?: AuditSettings
  addVaultRoots?: CandidateId[]
  removeVaultRoots?: CandidateId[]
  backupRoot?: CandidateId
  addPaths?: CandidateId[]
  removePaths?: CandidateId[]
  addApps?: ItemRef[]
  removeApps?: CandidateId[]
}

export type OperationFamily = "regular" | "highRisk" | "uninstall" | "restore" | "purge" | "rollback"
export interface PlanReviewItem {
  id: CandidateId
  action: ActionKind
  label: string
  risk: RiskLevel
  reversible: boolean
  allocatedBytes: number
  blockedReason: string | null
  requiresAck: boolean
}
export interface PlanReviewTotals {
  count: number
  allocatedBytes: number
  reclaimableBytes: number
  immediateReleaseBytes: number
}
export interface PlanReview {
  generation: ScanGeneration
  planVersion: PlanVersion
  family: OperationFamily
  items: PlanReviewItem[]
  totals: PlanReviewTotals
  warnings: string[]
  expiresAtMs: number
}
export interface HighRiskAckTokenView { id: CandidateId; token: string; expiresAtMs: number }
export type ExecutionPhase = "draft" | "awaitingAck" | "running" | "completed" | "partial" | "cancelled" | "needsReview"
export type ExecutionOutcomeKind = "succeeded" | "skipped" | "failed" | "blocked" | "cancelled" | "unverified"
export interface ExecutionReport {
  generation: ScanGeneration
  planVersion: PlanVersion
  phase: ExecutionPhase
  total: number
  items: ExecutionResultItem[]
  batchId: CandidateId | null
  invalidatedSources: string[]
}
export type QuarantineState = "isolated" | "restored" | "purged" | "pending" | "conflict" | "offline" | "needsReview"
export interface QuarantineEntryView {
  id: CandidateId
  batchId: CandidateId
  originalPath: string
  volumeLabel: string
  risk: RiskLevel
  allocatedBytes: number
  createdAtMs: number
  expiresAtMs: number
  state: QuarantineState
  canRestore: boolean
  canPurge: boolean
  blockedReason: string | null
}
export interface QuarantineBatchView {
  id: CandidateId
  createdAtMs: number
  entries: QuarantineEntryView[]
  canRestore: boolean
  canPurge: boolean
}
export interface QuarantineSummaryView {
  generation: ScanGeneration
  batches: QuarantineBatchView[]
  allId: CandidateId | null
  expiredId: CandidateId | null
  usedBytes: number
  limitBytes: number
  warnings: string[]
}
export interface RegistryBackupView {
  id: CandidateId
  kind: StartupProofKind
  label: string
  createdAtMs: number
  canRollback: boolean
  blockedReason: string | null
}
export interface BackupListView { generation: ScanGeneration; backups: RegistryBackupView[] }
export interface AuditEntryView {
  timestampMs: number
  batchId: CandidateId | null
  action: ActionKind
  outcome: ExecutionOutcomeKind
  count: number
  bytes: number
  reasonCode: string | null
  mode: WriteMode
}
export interface AuditQuery { cursor?: string; limit?: number; fromMs?: number; toMs?: number; action?: ActionKind; outcome?: ExecutionOutcomeKind }
export interface AuditPage { entries: AuditEntryView[]; nextCursor: string | null }
export type AppErrorCode = "readOnly" | "unsupported" | "stale" | "protected" | "ackRequired" | "conflict" | "busy" | "quota" | "backupFailed" | "needsReview" | "cancelled" | "invalidRequest"
export interface AppErrorDto {
  code: AppErrorCode
  retryable: boolean
  invalidatedSources: string[]
  actionHint: string
}

export interface PlanRef { generation: ScanGeneration; planVersion: PlanVersion }
export interface AckRef { id: CandidateId; token: string }
export interface ExecuteRequest extends PlanRef { acks?: AckRef[] }

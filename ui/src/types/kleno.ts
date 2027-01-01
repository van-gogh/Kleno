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

export type ExecutionOutcome = "succeeded" | "skipped" | "failed" | "blocked" | "cancelled"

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
  publisher: string | null
  displayCommand: string
  requiresAdmin: boolean
  protectedReason: string | null
}

export interface OptimizeSuggestion {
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

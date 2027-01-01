// SPDX-License-Identifier: GPL-3.0-or-later
import { invoke, isTauri } from "@tauri-apps/api/core"
import notices from "../../../THIRD_PARTY_NOTICES.md?raw"
import license from "../../../LICENSE?raw"
import type {
  AckRef, AppErrorDto, AppInfo, AuditPage, AuditQuery, BackupListView, CandidateId,
  CleanScanSnapshot, DiskScanSnapshot, ExecuteRequest, ExecutionReport, FileLockHolder,
  HighRiskAckTokenView, ItemRef, MonitorSnapshot, PickedLocationView, PlanRef, PlanReview,
  QuarantineSummaryView, RevealTarget, SettingsPatch, SettingsView, StartupScanSnapshot,
  UninstallScanSnapshot,
} from "../types/kleno"

export const preview = !isTauri()
const previewHint = "浏览器预览仅供查看，未执行任何本机操作。"

const settings: SettingsView = {
  revision: 0,
  general: { startTab: "clean", density: "comfortable", motion: "system", readOnly: true, closeBehavior: "exit" },
  scan: { tempAgeDays: 7 },
  audit: { maxFiles: 5, fileMib: 4 },
  vaults: [], limitMib: 2048, remindAtPercent: 80, retentionDays: 14, reminders: true,
  backupRoot: { id: "preview", label: "预览环境无备份目录", volumeLabel: "" },
  protectedPaths: [], protectedApps: [], corruption: "healthy", invalidatedSources: [],
}

function read<T>(command: string, sample: T, args?: Record<string, unknown>): Promise<T> {
  return preview ? Promise.resolve(structuredClone(sample)) : invoke<T>(command, args)
}

function native<T>(command: string, request?: object): Promise<T> {
  if (preview) {
    return Promise.reject({
      code: "readOnly", retryable: false, invalidatedSources: [], actionHint: previewHint,
    } satisfies AppErrorDto)
  }
  return invoke<T>(command, request === undefined ? undefined : { request })
}

const itemRef = ({ id, generation }: ItemRef): ItemRef => ({ id, generation })
const planRef = ({ generation, planVersion }: PlanRef): PlanRef => ({ generation, planVersion })
const ackRef = ({ id, token }: AckRef): AckRef => ({ id, token })

// Single v1 command inventory. Keep the legacy query_file_locks argument flat.
export const ipc = {
  getAppInfo: () => read<AppInfo>("get_app_info", {
    name: "Kleno", version: "1.0.0", readOnly: true, mode: "readOnlyDev",
    allowedActions: [], blockedReasons: [previewHint], policyRevision: 0, tempAgeDays: 7,
  }),
  scanClean: () => read<CleanScanSnapshot>("scan_clean", { generation: 0, categories: [], candidates: [] }),
  scanUninstall: () => read<UninstallScanSnapshot>("scan_uninstall", { generation: 0, apps: [], leftovers: [] }),
  scanDisk: () => read<DiskScanSnapshot>("scan_disk", { generation: 0, nodes: [], rects: [] }),
  getMonitorSnapshot: () => read<MonitorSnapshot>("get_monitor_snapshot", { samples: [], processes: [] }),
  queryFileLocks: (id: CandidateId) => read<FileLockHolder[]>("query_file_locks", [], { id }),
  scanStartup: () => read<StartupScanSnapshot>("scan_startup", { generation: 0, items: [], suggestions: [] }),
  getNotices: () => read("get_notices", notices),
  getLicense: () => read("get_license", license),
  getSettings: () => read("get_settings", settings),
  listQuarantine: () => read<QuarantineSummaryView>("list_quarantine", {
    generation: 0, batches: [], allId: null, expiredId: null,
    usedBytes: 0, limitBytes: settings.limitMib * 1024 ** 2, warnings: [previewHint],
  }),
  listBackups: () => read<BackupListView>("list_backups", { generation: 0, backups: [] }),
  listAudit: (request: AuditQuery = {}) => read<AuditPage>("list_audit", {
    entries: [], nextCursor: null,
  }, { request }),

  saveSettings: (revision: number, patch: SettingsPatch) => native<SettingsView>("save_settings", { revision, patch }),
  resetSettings: (revision: number) => native<SettingsView>("reset_settings", { revision }),
  pickVaultRoot: () => native<PickedLocationView | null>("pick_vault_root"),
  pickBackupRoot: () => native<PickedLocationView | null>("pick_backup_root"),
  pickProtectedPath: () => native<PickedLocationView | null>("pick_protected_path"),
  buildPlan: (items: ItemRef[]) => native<PlanReview>("build_plan", { items: items.map(itemRef) }),
  planRestore: (item: ItemRef) => native<PlanReview>("plan_restore", itemRef(item)),
  planPurge: (item: ItemRef) => native<PlanReview>("plan_purge", itemRef(item)),
  planRollback: (item: ItemRef) => native<PlanReview>("plan_rollback", itemRef(item)),
  ackHighRisk: ({ id, generation, planVersion }: ItemRef & PlanRef) =>
    native<HighRiskAckTokenView>("ack_high_risk", { id, generation, planVersion }),
  executePlan: (plan: ExecuteRequest) =>
    native<ExecutionReport>("execute_plan", { ...planRef(plan), acks: plan.acks?.map(ackRef) ?? [] }),
  getExecution: (plan: PlanRef) => native<ExecutionReport>("get_execution", planRef(plan)),
  cancelPlan: (plan: PlanRef) => native<ExecutionReport>("cancel_plan", planRef(plan)),
  revealInExplorer: (item: RevealTarget) => native<void>("reveal_in_explorer", { source: "disk", ...itemRef(item) }),
  requestExitReadOnlyNextLaunch: (revision: number) =>
    native<SettingsView>("request_exit_read_only_next_launch", { revision }),
}

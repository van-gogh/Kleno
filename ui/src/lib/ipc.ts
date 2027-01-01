// SPDX-License-Identifier: GPL-3.0-or-later
import { invoke, isTauri } from "@tauri-apps/api/core"
import notices from "../../../THIRD_PARTY_NOTICES.md?raw"
import type {
  AppInfo, CandidateId, CleanScanSnapshot, DiskScanSnapshot, FileLockHolder,
  MonitorSnapshot, StartupScanSnapshot, UninstallScanSnapshot,
} from "../types/kleno"

export const preview = !isTauri()

interface Replies {
  get_app_info: AppInfo
  scan_clean: CleanScanSnapshot
  scan_uninstall: UninstallScanSnapshot
  scan_disk: DiskScanSnapshot
  get_monitor_snapshot: MonitorSnapshot
  query_file_locks: FileLockHolder[]
  scan_startup: StartupScanSnapshot
  get_notices: string
}

const mock: Replies = {
  get_app_info: { name: "Kleno", version: "0.1.0", readOnly: true },
  scan_clean: { generation: 0, categories: [], candidates: [] },
  scan_uninstall: { generation: 0, apps: [], leftovers: [] },
  scan_disk: { generation: 0, nodes: [], rects: [] },
  get_monitor_snapshot: { samples: [], processes: [] },
  query_file_locks: [],
  scan_startup: { generation: 0, items: [], suggestions: [] },
  get_notices: notices,
}

function read<K extends keyof Replies>(command: K, args?: { id: CandidateId }): Promise<Replies[K]> {
  return preview ? Promise.resolve(structuredClone(mock[command])) : invoke<Replies[K]>(command, args)
}

export const ipc = {
  getAppInfo: () => read("get_app_info"),
  scanClean: () => read("scan_clean"),
  scanUninstall: () => read("scan_uninstall"),
  scanDisk: () => read("scan_disk"),
  getMonitorSnapshot: () => read("get_monitor_snapshot"),
  queryFileLocks: (id: CandidateId) => read("query_file_locks", { id }),
  scanStartup: () => read("scan_startup"),
  getNotices: () => read("get_notices"),
}

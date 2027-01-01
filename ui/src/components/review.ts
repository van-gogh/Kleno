// SPDX-License-Identifier: GPL-3.0-or-later
import type { CandidateItem, InstalledApp, StartupItem, RiskLevel } from "../types/kleno"

export const risks = { low: "低风险", medium: "中风险", high: "高风险", protected: "受保护" }
export const sources = { win32Registry: "Win32", msi: "MSI", storeMsix: "Store", unregistered: "未注册" }
export const startupSources = {
  hkcuRun: "HKCU", hklmRun: "HKLM", startupFolder: "启动目录", scheduledTask: "计划任务", storeTask: "Store",
}
export const methods = {
  quarantine: "同卷隔离", interactiveUninstaller: "交互式卸载", registryBackup: "注册表备份", readOnly: "仅查看",
}

export interface Review {
  id: string
  name: string
  path: string
  risk: RiskLevel
  reason: string | null
  method: string
  allocatedBytes: number
  logicalBytes: number
  admin: boolean
}

export function candidate(c: CandidateItem, parentBlock?: string | null): Review {
  const reason = parentBlock || c.protectedReason || (c.risk === "protected" ? "受保护项目" :
    c.reversibility === "readOnly" ? "规则仅允许查看" : null)
  return { id: c.id, name: c.displayName, path: c.displayPath, risk: reason ? "protected" : c.risk,
    reason, method: methods[c.reversibility], admin: c.requiresAdmin,
    allocatedBytes: c.size.allocatedBytes, logicalBytes: c.size.logicalBytes }
}

export function application(a: InstalledApp): Review {
  const reason = a.wsl !== "none" ? "WSL 保护，禁止卸载或清理关联数据" :
    a.protectedReason || (a.source === "unregistered" ? "未注册，无可信卸载入口" : null)
  return { id: a.id, name: a.name, path: a.installLocation ?? "", risk: reason ? "protected" : "high",
    reason, method: methods.interactiveUninstaller, admin: a.requiresAdmin,
    allocatedBytes: a.size.allocatedBytes, logicalBytes: a.size.logicalBytes }
}

export function startup(a: StartupItem): Review {
  const reason = a.protectedReason || (!a.enabled ? "已停用" :
    a.source !== "hkcuRun" && a.source !== "hklmRun" ? "非 Run 注册表项，仅查看" : null)
  return { id: a.id, name: a.name, path: a.displayCommand, risk: reason ? "protected" : "medium",
    reason, method: "备份并停用启动项", admin: a.requiresAdmin, allocatedBytes: 0, logicalBytes: 0 }
}

export function eligible(items: Review[]) {
  const map = new Map<string, Review>()
  const blocked = new Set<string>()
  for (const item of items) {
    if (!item.id || item.reason || item.risk === "protected") {
      blocked.add(item.id)
      map.delete(item.id)
    } else if (!blocked.has(item.id)) {
      const previous = map.get(item.id)
      const priority = { low: 0, medium: 1, high: 2, protected: 3 }
      if (!previous || priority[item.risk] > priority[previous.risk]) map.set(item.id, item)
    }
  }
  return map
}

export function bytes(n: number | undefined) {
  if (n == null || !Number.isFinite(n)) return "—"
  const level = Math.min(5, Math.floor(Math.log2(Math.max(1, n)) / 10))
  return Number((n / 1024 ** level).toFixed(1)) + " " + ["B","KB","MB","GB","TB","PB"][level]
}

export function matches(query: string, ...values: (string | null)[]) {
  return values.join(" ").toLowerCase().includes(query.trim().toLowerCase())
}

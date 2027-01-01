// SPDX-License-Identifier: GPL-3.0-or-later
import type { ActionKind, CandidateItem, InstalledApp, StartupItem, RiskLevel, CleanScanSnapshot,
  StartupScanSnapshot, UninstallScanSnapshot } from "../types/kleno"

export const risks = { low: "低风险", medium: "中风险", high: "高风险", protected: "受保护" }
export const sources = { win32Registry: "Win32", msi: "MSI", storeMsix: "Store", unregistered: "未注册" }
export const startupSources = {
  hkcuRun: "当前用户 Run", hklmRun: "本机 Run", startupFolder: "启动目录", scheduledTask: "计划任务", storeTask: "Store",
}
export const methods = {
  quarantine: "同卷隔离", interactiveUninstaller: "交互式卸载", registryBackup: "注册表备份", readOnly: "仅查看",
}

export interface Review {
  action: ActionKind
  id: string
  name: string
  path: string
  risk: RiskLevel
  reason: string | null
  source: "clean" | "uninstall" | "startup"
  evidence: string[]
  method: string
  allocatedBytes?: number
  logicalBytes?: number
  reclaimableBytes?: number
  admin: boolean
}

export function candidate(c: CandidateItem, parentBlock?: string | null): Review {
  const reason = [c.protectedReason,parentBlock].filter(Boolean).join(" · ") || (c.risk === "protected" ? "受保护项目" :
    c.reversibility !== "quarantine" ? "规则仅允许查看" :
    c.requiresAdmin ? "系统级，仅查看" :
    c.module !== "clean" || !c.displayPath?.trim() || c.size.isCloudPlaceholder || c.size.isReparsePoint ? "无法核实候选身份" : null)
  return { action:"quarantineIsolate", id: c.id, name: c.displayName, path: c.displayPath, risk: c.risk, reason,
    source: c.module === "clean" ? "clean" : "uninstall", evidence: c.evidence,
    method: methods[c.reversibility], admin: c.requiresAdmin,
    allocatedBytes: c.size.allocatedBytes, logicalBytes: c.size.logicalBytes, reclaimableBytes:c.size.reclaimableBytes }
}

export function application(a: InstalledApp): Review {
  const wsl = { feature: "系统功能", distroData: "发行版数据", orphanedShortcut: "遗留快捷方式", none: "" }
  const protection = a.wsl !== "none" ? "WSL " + (wsl[a.wsl] || "项目") + "受保护" :
    a.protectedReason || (a.source === "unregistered" ? "未注册，无可信卸载入口" : null)
  return { action:"uninstallInteractive", id: a.id, name: a.name, path: a.installLocation ?? "", risk: protection ? "protected" : "high",
    reason: protection || (a.requiresAdmin ? "系统级，仅查看" : a.source==="storeMsix" ? "请通过 Windows 设置卸载" : null), method: methods.interactiveUninstaller, admin: a.requiresAdmin,
    source: "uninstall", evidence: [sources[a.source]],
    allocatedBytes: a.size.allocatedBytes, logicalBytes: a.size.logicalBytes }
}

export const facts = { configured:"已配置", disabledByKleno:"由 Kleno 停用", taskEnabled:"已启用", taskDisabled:"已停用", unknown:"未知" }
export function startup(a: StartupItem): Review {
  const admin = a.requiresAdmin || a.source==="hklmRun"
  const action = a.source==="hkcuRun" ? "startupRunToggle" :
    a.source==="startupFolder" ? "startupLinkToggle" : "startupTaskToggle"
  const configured = a.source==="scheduledTask" ? a.controlState==="taskEnabled" :
    (a.source==="hkcuRun" || a.source==="startupFolder") && a.controlState==="configured"
  const reason = a.protectedReason || (admin ? "系统级，仅查看" :
    !a.id?.trim() || !a.displayCommand?.trim() ? "启动项身份缺失" :
    a.backupId && a.controlState==="disabledByKleno" ? "可核对备份" :
    !a.canToggle || !configured ? "此状态仅供查看" : null)
  return { id:a.id, action, name:a.name, path:a.displayCommand, risk:reason?"protected":"medium",
    reason, source:"startup", evidence:[startupSources[a.source], facts[a.controlState] || "未知"],
    method:"备份并停用启动项", admin }
}

export function restrictions(items: Review[]) {
  const blocked = new Map<string, string>()
  const seen = new Map<string, Review>()
  const high = new Map<string, Review>()
  const available = new Map<string, Review>()
  for (const item of items) {
    const prior = seen.get(item.id)
    const invalid = !item.id?.trim() || !item.name?.trim()
    const conflict = prior && (["source","action","name","path","method","admin","logicalBytes","allocatedBytes","reclaimableBytes"] as const)
      .some(field => prior[field] !== item[field])
    const reason = item.reason || (item.admin ? "系统级，仅查看" : invalid ? "缺少有效身份" : conflict ? "候选身份冲突" :
      prior && (prior.risk==="high") !== (item.risk==="high") ? "风险判定冲突" : !["low","medium","high"].includes(item.risk) ? "受保护项目" : null)
    if (reason && (!blocked.has(item.id) || item.risk === "protected")) blocked.set(item.id, reason)
    if (!prior || item.risk === "medium") seen.set(item.id, item)
  }
  for (const [id, item] of seen) if (!blocked.has(id)) {
    if (item.risk==="high") { high.set(id,item); blocked.set(id,"高风险，需单项确认") }
    else available.set(id,item)
  }
  return { blocked, available, high }
}
export const eligible = (items: Review[]) => restrictions(items).available

export function catalog(clean?: CleanScanSnapshot, uninstall?: UninstallScanSnapshot,
  startupData?: StartupScanSnapshot, stale: string[] = []) {
  const apps = uninstall?.apps.map(application) ?? []
  const parents = new Map<string, string>()
  for (const app of apps) parents.set(app.id, !app.id?.trim() || parents.has(app.id)
    ? "父应用身份冲突或缺失" : "关联应用 · " + (app.reason || "残留需卸载后重新验证"))
  const leftover = (row: UninstallScanSnapshot["leftovers"][number]) =>
    ({ ...candidate(row.candidate, parents.get(row.appId) ?? "未匹配父应用"), source:"uninstall" as const })
  const rows = [
    ...clean?.candidates.map(c => candidate(c)) ?? [], ...apps,
    ...uninstall?.leftovers.map(leftover) ?? [], ...startupData?.items.map(startup) ?? [],
  ]
  const result = restrictions(rows.map(i => stale.includes(i.source) && !i.reason
    ? { ...i, reason:"上次结果已失效" } : i))
  return { ...result, leftover }
}

export function bytes(n: number | undefined) {
  if (n == null || !Number.isFinite(n) || n<0) return "—"
  const level = Math.min(5, Math.floor(Math.log2(Math.max(1, n)) / 10))
  return Number((n / 1024 ** level).toFixed(1)) + " " + ["B","KB","MB","GB","TB","PB"][level]
}

export function matches(query: string, ...values: (string | null)[]) {
  return values.join(" ").toLowerCase().includes(query.trim().toLowerCase())
}

// SPDX-License-Identifier: GPL-3.0-or-later
import type { CandidateItem, CleanScanSnapshot } from "../types/kleno"

export function cleanModel(data:CleanScanSnapshot, available:ReadonlyMap<string,unknown>) {
  const byId = new Map<string,CandidateItem>()
  const invalid:CandidateItem[] = []
  for (const row of data.candidates) {
    if (!row.id?.trim()) invalid.push(row)
    else if (!byId.has(row.id) || row.risk==="medium") byId.set(row.id,row)
  }
  const rows = [...byId.values(),...invalid]
  const valid = rows.filter(c => available.has(c.id))
  const total = (items:CandidateItem[]) => items.reduce((sum,c) =>
    sum+(available.has(c.id)?c.size.reclaimableBytes:0),0)
  const assigned = new Set<string>()
  const titles = new Set<string>()
  const duplicates = new Set<string>()
  for (const group of data.categories) {
    if (titles.has(group.title)) duplicates.add(group.title)
    titles.add(group.title)
  }
  const groups = data.categories.map(g => {
    const list = [...new Set(g.candidateIds)].flatMap(id => {
      assigned.add(id)
      return byId.get(id) ?? []
    })
    return { id:g.id, name:duplicates.has(g.title)?g.title+" · "+g.id:g.title, list }
  })
  const other = rows.filter(c => !assigned.has(c.id) || !c.id?.trim())
  if (other.length) groups.push({ id:"",name:"未归类", list:other })
  return { rows, count:valid.length, total, groups:groups.filter(g => g.list.length) }
}
export type CleanModel = ReturnType<typeof cleanModel>

export function lockReason(item:CandidateItem, stale:boolean, preview:boolean, conflict?:string) {
  if (!item.id?.trim()) return "缺少候选标识"
  if (stale) return "结果已失效，请重新扫描"
  if (conflict?.includes("身份")) return conflict
  if (item.size.isCloudPlaceholder) return "云占位文件不可查询"
  if (item.size.isReparsePoint) return "重解析点不可查询"
  if (preview) return "示例数据无法查询本机占用"
}

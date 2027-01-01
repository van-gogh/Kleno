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
  const fields = new Map(rows.map(c=>[c,[c.displayName,c.displayPath,...c.evidence].join(" ").toLowerCase()]))
  const top = valid.filter(c=>c.risk==="low" && c.size.reclaimableBytes>0 && c.reversibility==="quarantine")
    .sort((a,b)=>b.size.reclaimableBytes-a.size.reclaimableBytes).slice(0,10)
  const allocated = rows.reduce((sum,c)=>sum+c.size.allocatedBytes,0)
  const logical = rows.reduce((sum,c)=>sum+c.size.logicalBytes,0)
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
  const maximum=groups.reduce((max,g)=>Math.max(max,total(g.list)),0)
  return { rows, fields, top, maximum, allocated, logical, estimate:total(valid), count:valid.length, total,
    groups:groups.filter(g => g.list.length) }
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

export function suffixes(list:CandidateItem[]) {
  const names=new Map<string,CandidateItem[]>()
  const result=new Map<CandidateItem,string>()
  for (const row of list) {
    const name=row.displayName.toLowerCase()
    if(!names.has(name)) names.set(name,[])
    names.get(name)!.push(row)
  }
  for (const group of names.values()) {
    if (group.length<2) continue
    const parents=group.map(c=>c.displayPath.split(/[\\/]/).slice(0,-1))
    const pending=new Set(group.keys())
    for (let n=1;pending.size;n++) {
      const values=parents.map(parts=>parts.slice(-n).join("\\"))
      const counts=new Map<string,number>()
      for(const v of values) counts.set(v.toLowerCase(),(counts.get(v.toLowerCase())??0)+1)
      for(const i of pending) if(parents[i].length<=n || counts.get(values[i].toLowerCase())===1) {
        result.set(group[i],values[i])
        pending.delete(i)
      }
    }
  }
  return result
}

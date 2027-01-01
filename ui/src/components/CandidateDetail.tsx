// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useRef, useState } from "react"
import { ScanSearch } from "lucide-react"
import { ipc, preview } from "../lib/ipc"
import type { CandidateItem, FileLockHolder } from "../types/kleno"
import { Limits, Path, Risk } from "./Controls"
import type { Selection } from "./useSnapshots"
import { candidate, bytes, methods } from "./review"
import { lockReason } from "./cleanModel"

function Locks({ id,reason }: { id:string, reason?:string }) {
  const [result,setResult] = useState<FileLockHolder[]|"busy"|"failed">()
  const active = useRef(true)
  useEffect(() => () => { active.current=false },[])
  async function query() {
    if (reason || result==="busy") return
    setResult("busy")
    try {
      const res = await ipc.queryFileLocks(id)
      if (active.current) setResult(res)
    } catch { if (active.current) setResult("failed") }
  }
  return <div className="row lock-query">
    <button disabled={!!reason || result==="busy"} onClick={query}><ScanSearch/>
      {result==="busy"?"查询中":result==="failed"?"重试查询":"查看占用进程"}</button>
    <span role="status">{reason || (result==="failed"?"查询失败，请重试或重新扫描":
      Array.isArray(result) && (result.length ? result.map(p =>
        p.processName+" · PID "+p.pid+(p.serviceName?" · "+p.serviceName:"")).join("，"):"未报告占用进程"))}</span>
  </div>
}

export function CandidateDetail({ item:c,reason,stale,selection }: { selection:Selection, item:CandidateItem,reason?:string,stale:boolean }) {
  const s = c.size
  return <section className="detail">
    <b>{c.displayName}</b><Path path={c.displayPath}/>
    {reason ? <Limits item={candidate(c)} selection={selection}/> : <p>{c.evidence.join(" · ") || "未提供依据"}</p>}
    <p><Risk risk={c.risk}/>　规则 {c.ruleVersion || "未提供"}　{methods[c.reversibility]}</p>
    <p>实占 {bytes(s.allocatedBytes)}　逻辑 {bytes(s.logicalBytes)}　预计 {bytes(s.reclaimableBytes)}
      {s.hardLinkCount>1 && "　硬链接 "+s.hardLinkCount}{s.isCloudPlaceholder && "　云占位"}{s.isReparsePoint && "　重解析点"}</p>
    <Locks id={c.id} reason={lockReason(c,stale,preview,reason)}/>
  </section>
}

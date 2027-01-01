// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect,useState } from "react"
import { Panel, type PanelProps } from "./Panel"
import { Empty, Path, Risk, WriteNotice } from "./Controls"
import { bytes } from "./review"
import { can,errorHint } from "./policy"
import { useSession } from "./Session"
import { ipc } from "../lib/ipc"
import type { QuarantineSummaryView } from "../types/kleno"

const states={isolated:"已隔离",restored:"已恢复",purged:"已清除",pending:"处理中",conflict:"冲突",offline:"离线",needsReview:"待核实"}
export function QuarantineDrawer({ onClose }: PanelProps) {
  const {info,plan,receipts}=useSession()
  const [data,set]=useState<QuarantineSummaryView>()
  const [error,fail]=useState("")
  useEffect(()=>{
    let live=true
    set(undefined)
    void ipc.listQuarantine().then(d=>{if(live)set(d)},e=>{if(live)fail(errorHint(e))})
    return ()=>{live=false}
  },[receipts])
  const batches=data?.batches.slice().sort((a,b)=>b.createdAtMs-a.createdAtMs)??[]
  const recent=batches.find(b=>b.entries.some(e=>e.state==="isolated"))
  function button(id:string|null,kind:"purge"|"restore",label:string,eligible=true) {
    if(!id||!data)return null
    const allowed=can(info,kind==="purge"?"quarantinePurge":"quarantineRestore")
    return <button className={kind==="purge"?"danger":"soft"} disabled={!eligible||!allowed}
      onClick={()=>plan({kind,item:{id,generation:data.generation}})}>{label}</button>
  }
  return <Panel focusContainer title="恢复仓" onClose={onClose}>
    <WriteNotice/>
    {error && <p role="alert">{error}</p>}
    {data?<><div>
      <div className="row">已占 {bytes(data.usedBytes)} / {bytes(data.limitBytes)}
        <span className="push">{batches.length} 个批次</span></div>
      <progress aria-label="隔离仓已占配额" max={data.limitBytes||1} value={data.usedBytes}/>
    </div>
    <div className="scroll" tabIndex={0}>
      {data.warnings.filter(w=>!info?.blockedReasons.includes(w)).map((w,i)=><p className="medium" key={i}>{w}</p>)}
      {recent && button(recent.id,"restore","查看最近批次恢复",recent.canRestore||recent.entries.some(e=>e.canRestore))}
      {!batches.length && <Empty>隔离后的文件按同卷暂存于此，随时可一键还原</Empty>}
      {batches.map(b=><section key={b.id}>
        <h3>{new Date(b.createdAtMs).toLocaleString()} · {b.entries.length} 项</h3>
        <div className="row">{button(b.id,"restore","核对恢复",b.canRestore||b.entries.some(e=>e.canRestore))}
          {button(b.id,"purge","永久清除此批",b.canPurge)}</div>
        {b.entries.map(e=><article className="entry" key={e.id}>
          <div className="row"><b>{states[e.state]}</b><Risk risk={e.risk}/>{e.volumeLabel} · {bytes(e.allocatedBytes)}</div>
          <Path path={e.originalPath}/>
          {e.blockedReason && <p className="medium">{e.blockedReason}</p>}
          {e.state==="isolated" && <p>到期提醒　{new Date(e.expiresAtMs).toLocaleDateString()}</p>}
          <div className="row">{button(e.id,"restore","恢复",e.canRestore)}{button(e.id,"purge","永久清除",e.canPurge)}</div>
        </article>)}
      </section>)}
    </div>
    <small>到期仅提醒。永久清除后无法恢复。</small>
    <div className="panel-foot row">{button(data.expiredId,"purge","永久清除到期项")}
      <span className="push"/>{button(data.allId,"purge","永久清除全部")}</div></>:
      !error && <p role="status">读取隔离记录…</p>}
  </Panel>
}

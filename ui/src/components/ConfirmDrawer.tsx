// SPDX-License-Identifier: GPL-3.0-or-later
import { X } from "lucide-react"
import { Panel, type PanelProps } from "./Panel"
import { Empty, Impact, Path, Risk, WriteNotice } from "./Controls"
import { bytes } from "./review"
import { can, impact } from "./policy"
import { useSession } from "./Session"
import type { Selection } from "./useSnapshots"

export function ConfirmDrawer({ selection,onClose }: PanelProps & { selection:Selection }) {
  const { info,plan,receipts }=useSession()
  const { items,clear,toggle }=selection
  const ready=items.filter(i=>can(info,i.action))
  return <Panel title={"核对清单 · "+items.length} onClose={onClose}>{close=><>
    <WriteNotice/>
    <Impact totals={impact(items)}/>
    <div className="scroll" tabIndex={0}>
      {(["medium","low"] as const).map(risk => (["clean","startup"] as const).map(source => {
        const group = items.filter(i => i.risk===risk && i.source===source)
        return group.length>0 && <section key={risk+source}>
          <h3><Risk risk={risk}/> · {source==="clean"?"清理":"启动项"} · {group.length}</h3>
          {group.map(i => <article className="entry" key={i.id}>
            <div className="row"><b>{i.name}</b>
              <button className="push" aria-label={"移除 "+i.name}
                onClick={e => { e.currentTarget.closest("dialog")?.querySelector("button")?.focus(); toggle(i.id) }}>
                <X/></button></div>
            <p>{i.evidence.join(" · ") || "未提供依据"}</p>
            <p>{i.method}　{source==="startup"?"大小不适用":"实占 "+bytes(i.allocatedBytes)+"　逻辑 "+bytes(i.logicalBytes)}</p>
            {!can(info,i.action)&&info?.mode==="fullWriteUser" && <p className="medium">此操作未开放，请移除后再核对</p>}
            <Path path={i.path}/>
          </article>)}
        </section>
      }))}
      {!items.length && <Empty>清单为空</Empty>}
      {receipts.length>0 && <section><h3>本次会话回执</h3>
        {receipts.map((r,i)=><button key={i} onClick={()=>plan({kind:"receipt",receipt:r})}>
          查看回执 · {r.plan.items[0]?.label} 等 {r.report.total} 项</button>)}</section>}
    </div>
    <div className="panel-foot row"><button data-return onClick={close}>返回</button>
      <button disabled={!items.length} onClick={clear}>清空勾选</button>
      <button className="primary push" disabled={!items.length || ready.length!==items.length}
        onClick={()=>plan({kind:"regular",items:items.map(selection.ref)})}>核对操作 {items.length} 项</button></div>
  </>}</Panel>
}

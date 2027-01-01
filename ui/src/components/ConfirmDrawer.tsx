// SPDX-License-Identifier: GPL-3.0-or-later
import { LockKeyhole, X } from "lucide-react"
import { Panel, type PanelProps } from "./Panel"
import { Admin, Empty, Path, Risk, WriteNotice } from "./Controls"
import { bytes } from "./review"
import type { Selection } from "./useSnapshots"

export function ConfirmDrawer({ selection,onClose }: PanelProps & { selection:Selection }) {
  const { items,clear,toggle } = selection
  return <Panel title={"核对清单 · "+items.length} onClose={onClose}>
    <WriteNotice/>
    <div className="scroll" tabIndex={0}>
      {(["medium","low"] as const).map(risk => (["clean","startup"] as const).map(source => {
        const group = items.filter(i => i.risk===risk && i.source===source)
        return group.length>0 && <section key={risk+source}>
          <h3><Risk risk={risk}/> · {source==="clean"?"清理":"启动项"} · {group.length}</h3>
          {group.map(i => <article className="entry" key={i.id}>
            <div className="row"><b>{i.name}</b>{i.admin && <Admin/>}
              <button className="push" aria-label={"移除 "+i.name}
                onClick={e => { e.currentTarget.closest("dialog")?.querySelector("button")?.focus(); toggle(i.id) }}>
                <X/></button></div>
            <p>{i.evidence.join(" · ") || "未提供依据"}</p>
            <p>{i.method}　{source==="startup"?"大小不适用":"实占 "+bytes(i.allocatedBytes)+"　逻辑 "+bytes(i.logicalBytes)}</p>
            <Path path={i.path}/>
          </article>)}
        </section>
      }))}
      {!items.length && <Empty>清单为空</Empty>}
    </div>
    <small>同卷隔离当下约释放 0 B。永久清除才可能释放空间，且不可恢复。交互式卸载可能无法撤销。</small>
    <div className="panel-foot row"><button disabled={!items.length} onClick={e => {
      e.currentTarget.closest("dialog")?.querySelector("button")?.focus()
      clear()
    }}>清空勾选</button>
      <button className="primary push" disabled><LockKeyhole/>确认执行</button></div>
  </Panel>
}

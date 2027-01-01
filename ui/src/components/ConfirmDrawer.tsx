// SPDX-License-Identifier: GPL-3.0-or-later
import { LockKeyhole, X } from "lucide-react"
import { Panel, type PanelProps } from "./Panel"
import { Admin, Path, Risk, WriteNotice } from "./Controls"
import { bytes, type Review } from "./review"

export function ConfirmDrawer({ items, remove, readOnly, onClose }: PanelProps & {
  items: Review[], remove: (id: string) => void, readOnly: boolean
}) {
  return <Panel title={"核对跨页清单 · " + items.length} onClose={onClose} drawer>
    <WriteNotice readOnly={readOnly} />
    <p>同卷隔离当下释放约 0 B。确认无需恢复后，在恢复仓二次永久清除才可释放空间。卸载程序可能无法撤销。</p>
    <div className="scroll">
      {(["high","medium","low"] as const).map(risk => {
        const group = items.filter(i => i.risk === risk)
        return group.length > 0 && <section key={risk}>
          <Risk risk={risk} count={group.length} />
          {group.map(i => <div className="entry" key={i.id}>
            <div className="row"><h3>{i.name}</h3>{i.admin && <Admin />}<div className="spacer" />
              <button className="quiet" aria-label={"移除 " + i.name} onClick={() => remove(i.id)}><X /></button></div>
            {i.method}　实占 {bytes(i.allocatedBytes)}　逻辑 {bytes(i.logicalBytes)}
            <Path path={i.path} />
          </div>)}
        </section>
      })}
      {!items.length && "清单为空"}
    </div>
    <button disabled className="primary"><LockKeyhole />确认执行</button>
  </Panel>
}

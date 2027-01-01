// SPDX-License-Identifier: GPL-3.0-or-later
import { LockKeyhole, Trash2, Undo2 } from "lucide-react"
import type { CandidateId, PlanVersion, QuarantineEntry } from "../types/kleno"
import { Panel, type PanelProps } from "./Panel"
import { bytes } from "./review"
import { Empty, Path, WriteNotice } from "./Controls"
import { useState } from "react"

interface Recovery {
  entries: QuarantineEntry[]
  version: PlanVersion
  restore: (id: CandidateId, version: PlanVersion) => Promise<void>
  purge: (id: CandidateId, version: PlanVersion) => Promise<void>
}

export function QuarantineDrawer({ onClose, readOnly, recovery }: PanelProps & {
  readOnly: boolean, recovery?: Recovery
}) {
  const [id, setId] = useState<string>()
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState("")
  const item = recovery?.entries.find(e => e.id === id)
  const locked = readOnly || !item || busy
  async function action(purge: boolean) {
    if (locked || !recovery || !item) return
    if (purge && !confirm) { setConfirm(true); return }
    setBusy(true)
    try {
      await (purge ? recovery.purge : recovery.restore)(item.id, recovery.version)
      setMessage(purge ? "已清除" : "已还原")
      setId(undefined)
    } catch { setMessage("操作失败，请刷新后重试") }
    finally { setBusy(false); setConfirm(false) }
  }
  return <Panel title="恢复仓" onClose={onClose} drawer>
    {(readOnly || !recovery) && <WriteNotice readOnly={readOnly} />}
    <p>隔离文件仍占用原卷空间。永久清除后无法还原。</p>
    <div className="scroll">
      {!recovery?.entries.length && <Empty>{recovery ? "暂无隔离记录" : "当前接口未提供隔离记录"}</Empty>}
      {recovery?.entries.map(e => <div className="entry" key={e.id}>
        <button disabled={readOnly || busy} aria-pressed={id === e.id}
          onClick={() => { setId(e.id); setConfirm(false); setMessage("") }}>
          {readOnly && <LockKeyhole />}{new Date(e.createdAtMs).toLocaleString()} · {bytes(e.size.allocatedBytes)}</button>
        <Path path={e.originalPath} /><Path path={e.quarantinePath} />
      </div>)}
    </div>
    <div role="status">{message}</div>
    <div className="row">
      <button disabled={locked} onClick={() => action(false)}>{locked ? <LockKeyhole /> : <Undo2 />}还原</button>
      <button className="high" disabled={locked} onClick={() => action(true)}>
        {locked ? <LockKeyhole /> : <Trash2 />}{confirm ? "确认永久清除" : "永久清除"}</button>
    </div>
  </Panel>
}

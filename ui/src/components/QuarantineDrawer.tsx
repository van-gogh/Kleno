// SPDX-License-Identifier: GPL-3.0-or-later
import { LockKeyhole } from "lucide-react"
import { Panel, type PanelProps } from "./Panel"
import { Empty, WriteNotice } from "./Controls"

export function QuarantineDrawer({ onClose }: PanelProps) {
  return <Panel title="恢复仓" onClose={onClose}>
    <WriteNotice/>
    <div className="scroll recovery-empty"><Empty>当前接口未提供隔离记录</Empty></div>
    <small>隔离文件仍占用原卷空间。永久清除需要二次确认，清除后无法还原。</small>
    <div className="panel-foot row"><button disabled><LockKeyhole/>还原</button>
      <button disabled className="push"><LockKeyhole/>永久清除</button></div>
  </Panel>
}

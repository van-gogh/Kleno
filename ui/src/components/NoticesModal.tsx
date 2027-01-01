// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from "react"
import { ipc } from "../lib/ipc"
import { Panel, type PanelProps } from "./Panel"

export function NoticesModal({ onClose }: PanelProps) {
  const [text, setText] = useState("正在读取…")
  useEffect(() => { void ipc.getNotices().then(setText, () => setText("无法读取开源声明。")) }, [])
  return <Panel title="第三方许可" onClose={onClose}>
    <b>Kleno · GPL-3.0-or-later</b>
    <pre className="scroll">{text}</pre>
  </Panel>
}

// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from "react"
import { ipc } from "../lib/ipc"
import { Panel, type PanelProps } from "./Panel"

export function NoticesModal({ onClose }: PanelProps) {
  const [text, setText] = useState("正在读取…")
  useEffect(() => { void ipc.getNotices().then(setText, () => setText("无法读取开源声明。")) }, [])
  return <Panel title="开源声明" onClose={onClose}>
    <div className="max-h-[65vh] overflow-auto text-sm leading-7 whitespace-pre-wrap">{text}</div>
  </Panel>
}

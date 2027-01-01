// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from "react"
import { ipc } from "../lib/ipc"
import type { AppInfo } from "../types/kleno"
import { Panel, type PanelProps } from "./Panel"
import { useElapsed } from "./Controls"

export function About({ info,onClose }: PanelProps & { info?:AppInfo }) {
  return <Panel title="关于 Kleno" onClose={onClose} kind="about">
    <p>版本　{info?.version || "未读取"}</p>
    <p>当前模式　只读{info?.readOnly!==true && "（宿主只读标记未确认）"}</p>
  </Panel>
}

export function NoticesModal({ onClose }: PanelProps) {
  const [start,retry] = useState(() => performance.now())
  const [text,setText] = useState<string>()
  const { slow } = useElapsed(text==null?start:0)
  useEffect(() => {
    let live = true
    void ipc.getNotices().then(t => { if (live) setText(t) },() => { if (live) setText("") })
    return () => { live=false }
  },[start])
  return <Panel title="开源许可" onClose={onClose} kind="notices">
    <b>Kleno · GPL-3.0-or-later</b>
    {text ? <pre className="scroll" tabIndex={0}>{text}</pre> :
      text==null ? <p role="status">{slow?"读取较慢，请稍候":"正在读取第三方声明…"}</p> :
        <div role="alert" className="row">无法读取第三方声明
          <button onClick={() => { setText(undefined); retry(performance.now()) }}>重试</button></div>}
  </Panel>
}

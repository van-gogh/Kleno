// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useLayoutEffect, useRef, useState } from "react"
import { ipc } from "../lib/ipc"
import { modeName } from "./policy"
import type { AppInfo } from "../types/kleno"
import { Panel, type PanelProps } from "./Panel"
import { useElapsed } from "./Controls"

export function About({ info,onClose }: PanelProps & { info?:AppInfo }) {
  return <Panel title="关于 Kleno" onClose={onClose} kind="about">
    <p>版本　{info?.version || "未读取"}</p>
    <p>当前模式　{modeName(info)}</p>
  </Panel>
}

function NoticeText({ text }: { text:string }) {
  const ref = useRef<HTMLPreElement>(null)
  const [overflow,setOverflow] = useState(false)
  useLayoutEffect(() => {
    const el = ref.current!
    const observer = new ResizeObserver(() => setOverflow(el.scrollHeight>el.clientHeight))
    observer.observe(el)
    return () => observer.disconnect()
  },[text])
  return <>
    <div className="row"><b>Kleno · GPL-3.0-or-later</b>
      {overflow && <small className="push">滚动查看完整声明</small>}</div>
    <pre ref={ref} className="scroll" tabIndex={0} aria-label="第三方声明">{text}</pre>
  </>
}

export function NoticesModal({ onClose }: PanelProps) {
  const [start,retry] = useState(() => performance.now())
  const [text,setText] = useState<string>()
  const { slow } = useElapsed(text==null?start:0,"slow")
  useEffect(() => {
    let live = true
    void ipc.getNotices().then(t => { if (live) setText(t) },() => { if (live) setText("") })
    return () => { live=false }
  },[start])
  return <Panel title="开源许可" onClose={onClose} kind="notices">
    {text ? <NoticeText text={text}/> : <>
      <b>Kleno · GPL-3.0-or-later</b>
      {text==null ? <p role="status">{slow?"读取较慢，请稍候":"正在读取第三方声明…"}</p> :
        <div role="alert" className="row">无法读取第三方声明
          <button className="secondary" onClick={e => {
            e.currentTarget.closest("dialog")?.querySelector("button")?.focus()
            setText(undefined)
            retry(performance.now())
          }}>重试</button></div>}
    </>}
  </Panel>
}

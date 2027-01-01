// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState, type ReactNode } from "react"
import { Check, Copy, Inbox, LockKeyhole, Search, Shield } from "lucide-react"
import { risks, type Review } from "./review"
import type { RiskLevel } from "../types/kleno"
import type { Scan, Selection } from "./useSnapshots"

export function Pick({ item, selection }: { item: Review, selection: Selection }) {
  const reason = selection.blocked.get(item.id) || item.reason
  return reason || !selection.available.has(item.id)
    ? <span className="locked" aria-label={reason || "不可核对"}><LockKeyhole /></span>
    : <label className="pick"><input type="checkbox" aria-label={"加入核对清单 "+item.name}
      checked={selection.selected.has(item.id)} onChange={() => selection.toggle(item.id)} /></label>
}

export function Risk({ risk, count }: { risk: RiskLevel, count?: number }) {
  return <span className={risk}>{risks[risk]}{count != null && " "+count}</span>
}
export const Admin = () => <span className="inline"><Shield />需管理员</span>
export const WriteNotice = () => <div className="inline"><LockKeyhole />只读模式，所有执行操作已锁定</div>

export function Path({ path, compact=false }: { path: string, compact?:boolean }) {
  const [status,setStatus] = useState("")
  async function copy() {
    try { await navigator.clipboard.writeText(path); setStatus("已复制") }
    catch { setStatus("请手动复制") }
    setTimeout(() => setStatus(""),1800)
  }
  const text = compact && path.length > 52 ? path.slice(0,20)+"…"+path.slice(-30) : path
  return <div className="path"><code title={path}>{text || "未提供路径"}</code>
    {path && <button aria-label="复制路径" title="复制路径" onClick={copy}>
      {status === "已复制" ? <Check /> : <Copy />}{status}</button>}</div>
}

export function Filter({ value, change, placeholder, label=placeholder }: {
  value:string, change:(s:string)=>void, placeholder:string, label?:string
}) {
  return <label className="search"><Search /><input type="search" value={value} aria-label={label}
    placeholder={placeholder} onChange={e => change(e.target.value)} /></label>
}

export function Tabs({ options, value, change, dock=false }: {
  options:string[], value:string, change:(s:string,keyboard:boolean)=>void, dock?:boolean
}) {
  const [index,setIndex] = useState(options.indexOf(value))
  useEffect(() => setIndex(options.indexOf(value)),[value])
  return <div className={dock ? "dock" : "tabs"} role="group" aria-label={dock ? "模块" : "视图"}
    onBlur={e => { if (!e.currentTarget.contains(e.relatedTarget)) setIndex(options.indexOf(value)) }}
    onKeyDown={e => {
      if (e.nativeEvent.isComposing) return
      const n = options.length
      const i = ({ Home:0,End:n-1,ArrowRight:(index+1)%n,ArrowLeft:(index+n-1)%n } as Record<string,number>)[e.key]
      if (i == null) return
      e.preventDefault()
      setIndex(i)
      e.currentTarget.querySelectorAll("button")[i].focus()
    }}>
    {dock && <i style={{transform:"translateX("+options.indexOf(value)*100+"%)"}}/>}
    {options.map((o,i) => <button key={o} tabIndex={index===i?0:-1}
      aria-pressed={value === o} onClick={e => change(o,!e.detail)}>{o}</button>)}</div>
}

export function Empty({ children, reset }: { children?:ReactNode, reset?:()=>void }) {
  return <div className="empty"><Inbox />{children ?? "没有匹配的项目"}
    {reset && <button onClick={reset}>清除筛选</button>}</div>
}

export function useElapsed(start = 0) {
  const [now,setNow] = useState(() => performance.now())
  useEffect(() => {
    if (!start) return
    const timer = setInterval(() => setNow(performance.now()),250)
    return () => clearInterval(timer)
  },[start])
  const seconds = Math.floor(Math.max(0,now-start)/1000)
  return { slow:seconds>=8, skeleton:now-start>=250,
    time:[Math.floor(seconds/60),seconds%60].map(t => String(t).padStart(2,"0")).join(":") }
}

export function Waiting({ scan, disk=false }: { scan:Scan, disk?:boolean }) {
  const { slow, skeleton } = useElapsed(scan.start)
  return <div className="waiting">
    <div className="row" role="status">
      <i className="dot"/>{slow ? "读取仍在进行，可停止等待" : "正在读取"}
      <button className="secondary" onClick={scan.stop}>停止等待</button>
    </div>
    {skeleton && <>
      {disk && <div aria-hidden="true" className="rank-placeholder"/>}
      <div className="skeleton" aria-hidden="true">
        {Array.from({ length:disk ? 5 : 6 },(_,i) => <span key={i}/>)}
      </div>
    </>}
  </div>
}

export function Feedback({ scan, retry=false }: { scan:Scan, retry?:boolean }) {
  const failed = scan.status === "failed"
  if (!failed && scan.status !== "stopped") return null
  return <div className="feedback" role={failed?"alert":"status"}>
    {failed ? "读取失败，请重试" : "已停止等待，后台读取可能继续，本次结果将忽略"}
    {scan.stale && " · 上次结果已失效，仅供查看"}
    {scan.pending ? " · 上次请求仍在后台，请稍后重试" :
      retry && <button className="secondary" onClick={scan.run}>重试</button>}
  </div>
}

export function RefreshNote({ scan }: { scan:Scan }) {
  return scan.count ? <span className="medium">刷新将移除 {scan.count} 项勾选</span> :
    scan.removed ? <span role="status">已移除 {scan.removed} 项勾选</span> : null
}

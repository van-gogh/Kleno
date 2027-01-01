// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react"
import { Check, Copy, Inbox, LockKeyhole, Search, Shield, ShieldCheck, ShieldAlert, TriangleAlert } from "lucide-react"
import { can, modeName } from "./policy"
import { useSession } from "./Session"
import { bytes, risks, type Review } from "./review"
import type { RiskLevel } from "../types/kleno"
import type { Scan, Selection } from "./useSnapshots"

export function Pick({ item, selection, explain }: { item: Review, selection: Selection, explain:React.MouseEventHandler<HTMLButtonElement> }) {
  const reason = selection.blocked.get(item.id) || item.reason
  return reason || !selection.available.has(item.id)
    ? <button className="locked" title={reason||"查看限制"} aria-label={"查看限制 "+item.name} onClick={explain}><LockKeyhole /></button>
    : <label className="pick"><input type="checkbox" aria-label={"加入核对清单 "+item.name}
      checked={selection.selected.has(item.id)} onChange={() => selection.toggle(item.id)} /></label>
}

export function Limits({item,selection}:{item:Review,selection:Selection}) {
  const {info,plan}=useSession()
  const high=selection.high.get(item.id)
  const enabled=high && can(info,high.action)
  const uninstall=item.action==="uninstallInteractive"
  return <div className="limits">
    <p>识别依据　{item.evidence.join(" · ") || "未提供"}</p>
    <p>限制原因　{selection.blocked.get(item.id) || item.reason || "未提供"}
      {high && !enabled && (info?.readOnly?" · "+modeName(info):" · 操作未开放")}</p>
    <div>可做的事　{enabled ? <button className="soft" onClick={()=>plan({
      kind:uninstall?"uninstall":"highRisk",items:[selection.ref(high)]})}>单项核对 · {uninstall?"交互卸载":"隔离"}</button> :
      uninstall && high ? "前往 Windows 设置 → 应用 → 已安装的应用" : "查看依据或复制路径"}</div>
  </div>
}
export function Risk({ risk, count, label }: { risk: RiskLevel, count?: number, label?:string }) {
  const Icon={low:ShieldCheck,medium:ShieldAlert,high:TriangleAlert,protected:LockKeyhole}[risk]
  return <span className={"risk "+risk}><Icon/>{label??risks[risk]}{count != null && " "+count}</span>
}
export const Admin = () => <span className="inline"><Shield />系统级，仅查看</span>
export function WriteNotice() {
  const {info}=useSession()
  return info?.mode==="fullWriteUser" && !info.readOnly ? null :
    <div className="inline"><LockKeyhole />{modeName(info)} · {info?.blockedReasons?.join(" · ") || "执行已锁定"}</div>
}
export function Capacity({value}:{value?:number}) {
  const text=bytes(value)
  const [n,u]=text.split(" ")
  return <span className="capacity">{u?<>{n} <span>{u}</span></>:"未知"}</span>
}
export function Impact({totals}:{totals?:{reclaimableBytes:number,immediateReleaseBytes:number}}) {
  return <div className="impact">
    <span>永久清除预计可回收 {totals?bytes(totals.reclaimableBytes):"不适用"}</span>
    <span>同卷隔离约释放 {totals?bytes(totals.immediateReleaseBytes):"不适用"}</span>
  </div>
}
export function CopyButton({value,label="复制路径",showLabel=false}:{value:string,label?:string,showLabel?:boolean}) {
  const [status,setStatus] = useState("")
  const seq=useRef(0)
  const timer=useRef<number>(undefined)
  useLayoutEffect(()=>{
    function reset(){ seq.current++; clearTimeout(timer.current); setStatus("") }
    reset()
    window.addEventListener("blur",reset)
    return ()=>{ window.removeEventListener("blur",reset); seq.current++; clearTimeout(timer.current) }
  },[value])
  async function copy() {
    const request=++seq.current
    clearTimeout(timer.current)
    setStatus("")
    try {
      await navigator.clipboard.writeText(value)
      if (seq.current!==request) return
      setStatus("已复制")
      timer.current=window.setTimeout(()=>{if(seq.current===request)setStatus("")},900)
    } catch { if(seq.current===request)setStatus("请手动复制") }
  }
  return <>
    <button className={showLabel?"soft":"copy"} aria-label={label} title={label} onClick={copy}>
      {status==="已复制"?<Check/>:<Copy/>}{showLabel&&label}</button>
    <span className="sr" role="status">{status}</span>
    {status==="请手动复制" && <code className="manual" tabIndex={0}>{value}</code>}
  </>
}
export function Path({ path, compact=false }: { path: string, compact?:boolean }) {
  const text = compact && path.length > 52 ? path.slice(0,20)+"…"+path.slice(-30) : path
  return <div className="path"><code title={path}>{text || "未提供路径"}</code>
    {path && <CopyButton value={path}/>}</div>
}

export function Filter({ value, change, placeholder, label=placeholder }: {
  value:string, change:(s:string)=>void, placeholder:string, label?:string
}) {
  const [composing,draft]=useState<string>()
  return <label className="search"><Search /><input type="search" value={composing??value}
    onCompositionStart={e=>draft(e.currentTarget.value)}
    onCompositionEnd={e=>{ draft(undefined); change(e.currentTarget.value) }} aria-label={label}
    placeholder={placeholder} onChange={e => composing!==undefined?draft(e.target.value):change(e.target.value)} /></label>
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

export function useElapsed(start = 0,mode:"clock"|"waiting"|"slow"="clock") {
  const [now,setNow] = useState(() => performance.now())
  useEffect(() => {
    if (!start) return
    let timer:number
    function sync() {
      clearTimeout(timer)
      if (document.hidden) return
      const current=performance.now()
      setNow(current)
      const elapsed=current-start
      const next=mode==="clock" ? (Math.floor(elapsed/1000)+1)*1000 :
        mode==="waiting" && elapsed<250 ? 250 : 8000
      if (next>elapsed) timer=window.setTimeout(sync,Math.ceil(next-elapsed))
    }
    sync()
    document.addEventListener("visibilitychange",sync)
    return ()=>{clearTimeout(timer);document.removeEventListener("visibilitychange",sync)}
  },[start,mode])
  const seconds = Math.floor(Math.max(0,now-start)/1000)
  return { slow:seconds>=8, skeleton:now-start>=250,
    time:[Math.floor(seconds/60),seconds%60].map(t => String(t).padStart(2,"0")).join(":") }
}

export function Dot() {
  const ref=useRef<HTMLElement>(null)
  useEffect(()=>{
    const finish=()=>{if(ref.current)ref.current.style.animation="none"}
    if(document.hidden || !document.hasFocus())finish()
    window.addEventListener("blur",finish)
    document.addEventListener("visibilitychange",finish)
    return ()=>{
      window.removeEventListener("blur",finish)
      document.removeEventListener("visibilitychange",finish)
    }
  },[])
  return <i className="dot" ref={ref}/>
}
export function Waiting({ scan, disk=false }: { scan:Scan, disk?:boolean }) {
  const { slow, skeleton } = useElapsed(scan.start,"waiting")
  return <div className="waiting">
    <div className="row" role="status">
      <Dot/>{slow ? "读取仍在进行，可停止等待" : "正在读取"}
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
    {scan.invalid ? "策略或数据已更改，请重新扫描" : failed ? "读取失败，请重试" : "已停止等待，后台读取可能继续，本次结果将忽略"}
    {scan.stale && " · 上次结果已失效，仅供查看"}
    {scan.pending ? " · 上次请求仍在后台，请稍后重试" :
      retry && <button className="secondary" onClick={scan.run}>重试</button>}
  </div>
}

export function RefreshNote({ scan }: { scan:Scan }) {
  return scan.warning && scan.count ? <span role="status" className="inline medium">
    重新扫描将移除 {scan.count} 项勾选
    <button className="soft" onClick={scan.proceed}>继续</button><button onClick={()=>scan.dismiss(true)}>返回</button></span> :
    scan.removed ? <span role="status">已移除 {scan.removed} 项勾选</span> : null
}

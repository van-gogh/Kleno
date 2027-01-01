// SPDX-License-Identifier: GPL-3.0-or-later
import { useLayoutEffect, useRef, useState } from "react"
import { ChevronLeft } from "lucide-react"
import { OpticalOrb } from "../components/OpticalOrb"
import { Dot, Feedback, RefreshNote, Risk, useElapsed } from "../components/Controls"
import type { Scan } from "../components/useSnapshots"

type Startup = Scan<"startup">
function CheckLog({ scan }: { scan:Startup }) {
  const el = useRef<HTMLDivElement>(null)
  const follow = useRef(true)
  const [fade,setFade] = useState(false)
  useLayoutEffect(() => {
    if (follow.current && el.current) el.current.scrollTop=el.current.scrollHeight
  },[scan.events])
  return <div className="check-log">
    <b>维护检查记录 · 只读</b>
    <div ref={el} className={"scroll"+(fade?" faded":"")} onScroll={e => {
      const box = e.currentTarget
      setFade(box.scrollTop>0)
      follow.current = box.scrollHeight-box.clientHeight-box.scrollTop<2
    }}>
      {scan.events.map((e,i) => <p key={i}><time>{e.time}</time>{e.text}</p>)}
    </div>
  </div>
}

function LogDisclosure({ scan }: { scan:Startup }) {
  const [expanded,setExpanded] = useState(false)
  return <details onToggle={e => {
    const el = e.currentTarget
    setExpanded(el.open)
    if (el.open) el.scrollIntoView({ block:"nearest" })
  }}>
    <summary aria-expanded={expanded}>{expanded?"收起":"查看"}本次检查记录</summary>
    <CheckLog scan={scan}/>
  </details>
}

export function OptimizePage({ scan,viewing,setViewing,go }: {
  scan:Startup, viewing:boolean, setViewing:(b:boolean)=>void, go:(p:"软件"|"清理",ids?:string[])=>void
}) {
  const busy = scan.status==="busy" && scan.owner==="optimize"
  const { time,slow } = useElapsed(busy?scan.start:0)
  const list = scan.data?.suggestions
  const targets=new Set(scan.stale?[]:scan.data?.items.map(i=>i.id))
  const own = scan.owner==="optimize" && scan.status==="done"
  const summary = own && list
  const hasAdvice = !!list?.length
  const showLog = scan.owner==="optimize" && !busy && !!scan.events.length && !(summary && hasAdvice)
  const hero = useRef<HTMLElement>(null)
  const show = viewing && hasAdvice && !busy
  useLayoutEffect(() => {
    const node = hero.current
    if (node?.offsetWidth && document.activeElement===document.body)
      node.querySelector<HTMLElement>(busy?".stop":"h1")?.focus()
  },[busy,show])
  return <section className={show?"advice":"hero"} ref={hero}>
    <div hidden={!show} className="advice-inner" key={scan.version}>
      <div className="row"><button onClick={() => setViewing(false)}><ChevronLeft/>返回汇总</button>
        <h1 tabIndex={-1}>优化建议</h1><small className="push">{scan.stale?"上次结果 · 仅供查看":
          own?"来自维护检查":"来自软件启动项"} · {scan.received}</small></div>
      <div className="scroll">{list?.map((s,i) => <article key={i}>
        <h3>{s.title}　<Risk risk={s.risk}/></h3><p>{s.description}</p>
        <small>依据　{s.evidence.join(" · ") || "未提供"}</small>
        {s.targetIds?.some(id=>targets.has(id)) && <button className="link"
          onClick={()=>go("软件",s.targetIds.filter(id=>targets.has(id)))}>查看对应启动项</button>}
      </article>)}
        {!list?.length && <p>本次未返回建议</p>}
        {show && own && <LogDisclosure scan={scan}/>}
      </div>
      <div className="row"><button className="soft" onClick={() => go("软件")}>查看启动项</button>
        <button className="link" onClick={() => go("清理")}>前往清理</button></div>
    </div>
    {!show && <>
      <OpticalOrb tone="titanium" busy={busy}/>
      {busy ? <div className="stage checking">
        <h1 tabIndex={-1}>正在检查建议</h1>
        <small><Dot/>{slow?"读取较慢 · ":""}已等待 {time} <RefreshNote scan={scan}/></small>
        <CheckLog scan={scan}/>
        <button className="soft stop" onClick={scan.stop}>停止等待</button>
      </div> : <div className={"stage"+(summary?" summary":"")+(showLog?" with-log":"")}>
        <h1 tabIndex={-1}>{summary ? list.length ? <><strong>{list.length}</strong> 条建议</> :
          "本次未返回建议":"查看启动与维护建议"}</h1>
        {summary && <div className="row muted">{scan.received} 收到
          {hasAdvice && <button className="link" onClick={scan.run}>重新检查</button>}</div>}
        <button className="primary" disabled={scan.pending} onClick={summary && hasAdvice?() => setViewing(true):scan.run}>
          {summary?(hasAdvice?"查看建议":"重新检查"):scan.status==="failed"?"重试检查":"检查建议"}</button>
        {!summary && <small>只读检查，不执行系统维护</small>}
        {hasAdvice && !summary && <button className="link" onClick={() => setViewing(true)}>查看上次建议 · {scan.received}</button>}
        <RefreshNote scan={scan}/><Feedback scan={scan}/>
        {showLog && <LogDisclosure key={scan.start} scan={scan}/>}
      </div>}
    </>}
  </section>
}

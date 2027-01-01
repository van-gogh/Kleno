// SPDX-License-Identifier: GPL-3.0-or-later
import { useLayoutEffect, useMemo, useRef } from "react"
import { OpticalOrb } from "../components/OpticalOrb"
import { Dot, Feedback, Impact, RefreshNote, useElapsed } from "../components/Controls"
import { CleanResults } from "../components/CleanResults"
import { useSession } from "../components/Session"
import { cleanModel } from "../components/cleanModel"
import type { Scan, Selection } from "../components/useSnapshots"

export function CleanPage({ scan,selection,full,setFull,confirm }: {
  scan:Scan<"clean">,selection:Selection,full:boolean,setFull:(v:boolean)=>void,confirm:()=>void
}) {
  const {settings,info}=useSession()
  const age=settings?.scan.tempAgeDays??info?.tempAgeDays
  const busy = scan.status==="busy"
  const { time,slow } = useElapsed(busy?scan.start:0)
  const model = useMemo(() => scan.data && cleanModel(scan.data,selection.available),[scan.data,selection.available])
  const hero = useRef<HTMLElement>(null)
  const wasFull = useRef(false)
  useLayoutEffect(() => {
    if (!full && (wasFull.current || document.activeElement===document.body) && hero.current?.offsetWidth)
      hero.current.querySelector<HTMLElement>(busy?".stop":wasFull.current?".primary":"h1")?.focus()
    wasFull.current=full
  },[full,busy])
  return <>
    {!full && <section className="hero" ref={hero}>
      <OpticalOrb tone="ice" busy={busy}/>
      {busy ? <div className="stage scanning">
        <h1 tabIndex={-1}>正在扫描 <span aria-hidden="true">· {time}</span></h1>
        <div className="row muted" role="status"><Dot/>{slow?"扫描仍在进行，可停止等待":"等待扫描结果"}</div>
        <button className="soft stop" onClick={scan.stop}>停止等待</button>
        <RefreshNote scan={scan}/>
      </div> : model ? <div className="stage summary">
        <h1 tabIndex={-1}>{!model.rows.length?"本次未返回候选项":!model.count?"暂无可核对项":"扫描汇总"}</h1>
        <Impact totals={model.count?{reclaimableBytes:model.estimate,immediateReleaseBytes:0}:undefined}/>
        <div className="row muted">可核对 {model.count} 项 · 尚未释放
          <button className="link" disabled={scan.pending} onClick={scan.run}>重新扫描</button></div>
        <button className="primary" onClick={() => setFull(true)}>查看结果</button>
        <RefreshNote scan={scan}/><Feedback scan={scan}/>
      </div> : <div className="stage">
        <h1 tabIndex={-1}>检查临时文件与缓存</h1>
        <button className="primary" disabled={scan.pending} onClick={scan.run}>{scan.status==="failed"?"重试扫描":"开始扫描"}</button>
        <small>{age && "临时文件过期阈值 "+age+" 天 · "}仅扫描，不会修改文件</small><Feedback scan={scan}/>
      </div>}
    </section>}
    {model && <CleanResults key={scan.version} scan={scan} selection={selection} model={model}
      full={full} close={() => setFull(false)} confirm={confirm}/>}
  </>
}

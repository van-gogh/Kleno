// SPDX-License-Identifier: GPL-3.0-or-later
import { RefreshCw } from "lucide-react"
import { useEffect, useState } from "react"
import { Feedback, Filter, RefreshNote, Tabs, Waiting } from "../components/Controls"
import { CustomSelect } from "../components/CustomSelect"
import { facts, sources, startupSources } from "../components/review"
import type { Scan, Selection } from "../components/useSnapshots"
import { StartupPage } from "./StartupPage"
import { UninstallPage } from "./UninstallPage"

export type Jump={generation:number, ids:string[], back:()=>void}
type Segment = "uninstall"|"startup"
export type Filters = { source:string, query:string, order:string, status:string }
const initial = (start:boolean) => ({ source:"全部来源", query:"", order:start?"启用优先":"占用优先", status:"全部状态" })
export function SoftwarePage({ segment,change,selection,uninstall,startup,jump }: {
  jump?:Jump, segment:Segment, change:(s:Segment)=>void, selection:Selection, uninstall:Scan<"uninstall">, startup:Scan<"startup">
}) {
  const start = segment==="startup"
  const [narrow,setNarrow] = useState(() => matchMedia("(max-width:1039px)").matches)
  useEffect(() => {
    const media = matchMedia("(max-width:1039px)")
    const resize = () => setNarrow(media.matches)
    media.addEventListener("change",resize)
    return () => media.removeEventListener("change",resize)
  },[])
  const searchLabel = start?"搜索启动项、来源或目标":"搜索应用、发布商或位置"
  const [filters,set] = useState({ startup:initial(true), uninstall:initial(false) })
  const locating=start && jump?.generation===startup.data?.generation && !startup.stale && jump
  const current = locating?initial(true):filters[segment]
  const scan = start ? startup : uninstall
  const update = (part:Partial<Filters>) => set({...filters,[segment]:{...current,...part}})
  const reset = () => update(initial(start))
  const busy = scan.status==="busy"
  return <section className="software">
    <div className="row toolbar">
      <Tabs options={["卸载","启动项"]} value={start?"启动项":"卸载"} change={v => change(v==="卸载"?"uninstall":"startup")}/>
      <div className="push"/>
      {locating?<button className="soft" onClick={locating.back}>返回优化建议</button>:<><CustomSelect label="来源" options={["全部来源","系统级，仅查看",...Object.values(start?startupSources:sources)]}
        value={current.source} onChange={source => update({source})}/>
      {start && <CustomSelect label="启用状态" options={["全部状态",...Object.values(facts)]}
        value={current.status} onChange={status => update({status})}/>}
      <CustomSelect label="排序" options={[initial(start).order,"按名称"]} value={current.order} onChange={order => update({order})}/>
      <Filter label={searchLabel} placeholder={narrow?(start?"搜索启动项":"搜索应用"):searchLabel} value={current.query}
        change={query => update({query})}/></>}
      <button aria-label="刷新" title="刷新" disabled={scan.pending} onClick={scan.run}><RefreshCw/></button>
    </div>
    <div className="row hint">{start?"勾选仅加入核对清单，不会改变启用状态":"查看应用与关联残留"}
      <RefreshNote scan={scan}/></div>
    {busy ? <Waiting scan={scan}/> : <Feedback scan={scan} retry/>}
    <div hidden={start || busy} className="scroll" key={"app"+uninstall.version}>
      {uninstall.data && <UninstallPage data={uninstall.data} filters={filters.uninstall} reset={reset} selection={selection}/>}
    </div>
    <div hidden={!start || busy} className="scroll" key={"run"+startup.version}>
      {startup.data && <StartupPage stale={startup.stale} jump={locating||undefined} data={startup.data} filters={locating?current:filters.startup} reset={reset} selection={selection}/>}
    </div>
  </section>
}

export function Monogram({ name }: { name:string }) {
  const color = [...name].reduce((n,c) => (n*31+c.charCodeAt(0))%360,13)
  return <span aria-hidden className="monogram" style={{backgroundColor:"hsl("+color+" 32% 39%)"}}>
    {Array.from(name)[0]?.toUpperCase()}</span>
}

// SPDX-License-Identifier: GPL-3.0-or-later
import { useAnchor } from "../components/useAnchor"
import { ChevronDown, ChevronUp } from "lucide-react"
import { Admin, Capacity, Empty, Limits, Path, Pick, Risk } from "../components/Controls"
import { application, bytes, matches, sources } from "../components/review"
import { Monogram, type Filters } from "./SoftwarePage"
import type { Selection } from "../components/useSnapshots"
import type { UninstallScanSnapshot } from "../types/kleno"

export function UninstallPage({ data,selection,filters,reset }: {
  data:UninstallScanSnapshot,selection:Selection,filters:Filters,reset:()=>void
}) {
  const {active,toggle}=useAnchor<number>()
  const residual=useAnchor<string>()
  const { query,source,order } = filters
  const apps = data.apps.map((a,i) => ({a,i})).filter(({a}) => (source==="系统级，仅查看" && a.requiresAdmin || source==="全部来源" || source===sources[a.source]) &&
    matches(query,a.name,a.publisher,a.installLocation))
    .sort(({a},{a:b}) => order==="按名称" ? a.name.localeCompare(b.name) :
      (b.size.logicalBytes || -1)-(a.size.logicalBytes || -1))
  const missing = data.leftovers.filter(l => !data.apps.some(a => a.id===l.appId))
  function leftovers(rows:UninstallScanSnapshot["leftovers"]) {
    return rows.map((l,j) => {
      const item = selection.leftover(l)
      const key=l.appId+"-"+j
      return <div className="entry" key={j}>
        <div className="row"><Pick item={item} selection={selection} explain={residual.toggle(key)}/><b>{item.name}</b><Risk risk={item.risk}/>
          {item.admin && <Admin/>}{bytes(item.allocatedBytes)}　{item.reason}</div>
        {residual.active===key&&<Limits item={item} selection={selection}/>}
        <Path path={item.path}/>依据　{item.evidence.join(" · ") || "未提供"}
      </div>
    })
  }
  return <>
    {apps.map(({a,i}) => {
      const item = application(a)
      const open = active===i
      const rows = open ? data.leftovers.filter(l => l.appId===a.id) : []
      const detail=toggle(i)
      return <article key={i}>
        <div className="app-row">
          <Pick item={item} selection={selection} explain={detail}/><Monogram name={a.name}/>
          <button className="name" onClick={detail} data-detail aria-expanded={open}>
            <b>{a.name}</b><small>{[a.publisher,a.version].filter(Boolean).join(" · ") || "发布商未提供"}</small></button>
          <span>{sources[a.source]}</span><span className="size">{a.size.logicalBytes?<Capacity value={a.size.logicalBytes}/>:"未提供估算"}</span>
          <span className="restriction">{selection.high.has(item.id)?<Risk risk="high" label="高风险卸载"/>:selection.blocked.get(item.id)||item.reason}</span>
          <button onClick={detail} aria-label={(open?"收起 ":"查看详情 ")+a.name}>
            <span>{open?"收起":"查看详情"}</span>{open?<ChevronUp/>:<ChevronDown/>}</button>
        </div>
        {open && <section className="detail">
          <b>{a.name}</b>　{a.publisher}　{a.version}　{sources[a.source]}　{item.admin && <Admin/>}
          <Path path={item.path}/><Risk risk={item.risk}/><Limits item={item} selection={selection}/>关联到此应用 · {rows.length} 项
          {leftovers(rows)}
        </section>}
      </article>
    })}
    {!apps.length && (data.apps.length?<Empty reset={reset}/>:<Empty>本次未返回应用</Empty>)}
    {!!missing.length && !query && source==="全部来源" &&
      <section className="detail">归属未确认 · 仅查看{leftovers(missing)}</section>}
  </>
}

// SPDX-License-Identifier: GPL-3.0-or-later
import { useLayoutEffect, useRef } from "react"
import { useAnchor } from "../components/useAnchor"
import { useSession } from "../components/Session"
import { can } from "../components/policy"
import { Admin, Limits, Empty, Path, Pick, Risk } from "../components/Controls"
import { facts, matches, startup, startupSources } from "../components/review"
import { Monogram, type Filters, type Jump } from "./SoftwarePage"
import type { Selection } from "../components/useSnapshots"
import type { StartupScanSnapshot } from "../types/kleno"

export function StartupPage({ data,selection,filters,reset,jump,stale }: {
  stale:boolean, jump?:Jump, data:StartupScanSnapshot, selection:Selection, filters:Filters, reset:()=>void
}) {
  const {active,toggle,choose}=useAnchor<number>()
  const first=useRef<HTMLButtonElement>(null)
  const {info,plan,reduced}=useSession()
  useLayoutEffect(()=>{
    if(!jump || !first.current) return
    const button=first.current
    button.focus({preventScroll:true})
    button.scrollIntoView({block:"center"})
    if(!reduced)button.closest("article")?.animate?.([{background:"#89c4ff28"},{background:"transparent"}],
      {duration:1200})
    choose(data.items.findIndex(a=>a.id===jump.ids[0]))
  },[jump,data,choose,reduced])
  const { query,source,status,order } = filters
  const rows = data.items.map((a,i) => ({a,i})).filter(({a}) =>
    (!jump || jump.ids.includes(a.id)) &&
    (source==="系统级，仅查看" && startup(a).admin || source==="全部来源" || source===startupSources[a.source]) &&
    (status==="全部状态" || facts[a.controlState]===status) &&
    matches(query,a.name,a.publisher,a.displayCommand,a.source,startupSources[a.source]))
    .sort(({a},{a:b}) => (order==="启用优先"?+b.enabled-+a.enabled:0) || a.name.localeCompare(b.name))
  if (!rows.length) return data.items.length?<Empty reset={reset}/>:<Empty>本次未返回启动项</Empty>
  return Object.entries(startupSources).map(([key,label]) => {
    const group = rows.filter(({a}) => a.source===key)
    return group.length>0 && <section key={key}>
      <h3 className="source">{label}　{group.length}</h3>
      {group.map(({a,i}) => {
        const item = startup(a)
        const reason = selection.blocked.get(item.id) || item.reason
        const restore=a.backupId && (a.controlState==="disabledByKleno" || a.controlState==="taskDisabled") &&
          !a.protectedReason && !item.admin && !stale && !reason?.includes("冲突")
        return <article key={i}>
          <div className="run-row">
            <Pick explain={toggle(i)} item={item} selection={selection}/><Monogram name={a.name}/>
            <button ref={a.id===jump?.ids[0]?first:null} className="name" data-detail aria-expanded={active===i} onClick={toggle(i)}>
              <b>{item.name}</b><small>{[label,a.publisher,a.displayCommand].filter(Boolean).join(" · ")}</small></button>
            <span className="restriction">{item.admin?<Admin/>:reason || "可加入核对"}</span>
            <span className="run-state">{facts[a.controlState] || "未知"}</span>
            {restore?<button disabled={!can(info,item.action)} className="soft"
              onClick={()=>plan({kind:"rollback",item:{id:a.backupId!,generation:data.generation}})}>拟恢复</button>:
              <span className="intent">{selection.selected.has(a.id)?"拟停用":""}</span>}
          </div>
          {active===i && <section className="detail">
            <b>{a.name}</b>　{label}　{a.publisher}　<Risk risk={item.risk}/>　{reason}
            {reason && <Limits item={item} selection={selection}/>}
            <Path path={a.displayCommand}/>
          </section>}
        </article>
      })}
    </section>
  })
}

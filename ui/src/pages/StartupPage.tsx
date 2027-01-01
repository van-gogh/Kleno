// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from "react"
import { Admin, Empty, Path, Pick, Risk } from "../components/Controls"
import { matches, startup, startupSources } from "../components/review"
import { Monogram, type Filters } from "./SoftwarePage"
import type { Selection } from "../components/useSnapshots"
import type { StartupScanSnapshot } from "../types/kleno"

export function StartupPage({ data,selection,filters,reset }: {
  data:StartupScanSnapshot, selection:Selection, filters:Filters, reset:()=>void
}) {
  const [active,setActive] = useState<number>()
  const { query,source,status,order } = filters
  const rows = data.items.map((a,i) => ({a,i})).filter(({a}) =>
    (source==="全部来源" || source===startupSources[a.source]) &&
    (status==="全部状态" || a.enabled===(status==="已启用")) &&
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
        return <article key={i}>
          <div className="run-row">
            <Pick item={item} selection={selection}/><Monogram name={a.name}/>
            <button className="name" data-detail aria-expanded={active===i} onClick={() => setActive(active===i?undefined:i)}>
              <b>{item.name}</b><small>{[label,a.publisher,a.displayCommand].filter(Boolean).join(" · ")}</small></button>
            <span className="restriction">{reason==="已停用"?"仅启用项可核对":reason || "可加入核对"}
              {a.requiresAdmin && <Admin/>}</span>
            <span className="run-state"><i className={a.enabled?"on":""}/>{a.enabled?"已启用":"已停用"}</span>
          </div>
          {active===i && <section className="detail">
            <b>{a.name}</b>　{label}　{a.publisher}　<Risk risk={item.risk}/>　{reason}
            <Path path={a.displayCommand}/>
          </section>}
        </article>
      })}
    </section>
  })
}

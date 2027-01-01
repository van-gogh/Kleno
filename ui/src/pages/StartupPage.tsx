// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from "react"
import { ArrowRight, Lightbulb } from "lucide-react"
import type { StartupScanSnapshot } from "../types/kleno"
import { Admin, Empty, Filter, Name, Path, Pick, Risk, Table, type Selection } from "../components/Controls"
import { matches, startup, startupSources } from "../components/review"

function target(command: string) {
  const executable = command.trim().match(/^(?:"([^"]+)"|([^\s]+))/)
  return (executable?.[1] || executable?.[2])?.split(/[\\/]/).pop() || "—"
}

export function StartupPage({ data, selection, clean }: {
  data: StartupScanSnapshot, selection: Selection, clean: () => void
}) {
  const [query, setQuery] = useState("")
  const [id, setId] = useState("")
  const rows = data.items.filter(a => matches(query, a.name, a.publisher, a.displayCommand, startupSources[a.source]))
  const current = rows.find(a => a.id === id) ?? rows[0]
  return <>
    <section className="list">
      <div className="tools"><Filter value={query} change={setQuery} placeholder="搜索启动项、来源或目标" />
        <div className="spacer" />已启用 {rows.filter(a => a.enabled).length} / {rows.length}</div>
      <Table count={rows.length} headings={["", "项目名称", "来源", "启动目标", "状态", "操作限制"]}>
        {rows.map(a => {
          const item = startup(a)
          return <tr key={a.id} onClick={() => setId(a.id)} aria-selected={current === a}>
            <td><Pick item={item} selection={selection} /></td>
            <Name name={item.name} choose={() => setId(a.id)} />
            <td><span className="badge">{startupSources[a.source]}</span></td>
            <td className="purpose"><span>{target(a.displayCommand)}</span></td>
            <td><span className={a.enabled ? "badge low" : "badge"}>{a.enabled ? "已启用" : "已停用"}</span></td>
            <td>{item.reason || "可备份停用"}</td>
          </tr>
        })}
      </Table>
      {current && <section className="detail">
        <div className="row"><h3>{current.name}</h3><Risk risk={startup(current).risk} />
          {current.requiresAdmin && <Admin />}{current.publisher}</div>
        <Path key={current.id} path={current.displayCommand} />
      </section>}
    </section>
    <section className="suggestions">
      <div className="row"><Lightbulb /><h3>优化建议</h3><div className="spacer" />
        <button onClick={clean}>前往日常清理<ArrowRight /></button></div>
      <div className="cards">{data.suggestions.map(s => {
        const target = data.items.find(a => a.id === s.id)
        return <article key={s.id}><div className="row"><b>{s.title}</b><Risk risk={s.risk} /></div>
          <p>预期效果 · {s.description}</p>
          <div>可逆性 · {target && !startup(target).reason ? "可通过注册表备份恢复" : "未提供"}　{s.evidence.join(" · ")}</div>
        </article>
      })}{!data.suggestions.length && <Empty>暂无建议</Empty>}</div>
    </section>
  </>
}

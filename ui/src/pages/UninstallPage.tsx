// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from "react"
import { ListOrdered, LockKeyhole } from "lucide-react"
import type { UninstallScanSnapshot } from "../types/kleno"
import { Admin, Filter, Name, Path, Pick, Risk, Table, Tabs, type Selection } from "../components/Controls"
import { CustomSelect } from "../components/CustomSelect"
import { application, bytes, candidate, matches, sources } from "../components/review"

export function UninstallPage({ data, selection }: { data: UninstallScanSnapshot, selection: Selection }) {
  const [source, setSource] = useState("全部")
  const [query, setQuery] = useState("")
  const [id, setId] = useState("")
  const [order, setOrder] = useState("从大到小")
  const apps = data.apps.filter(a => (source === "全部" || source === sources[a.source]) &&
    matches(query, a.name, a.publisher, a.installLocation))
    .sort((a, b) => (b.size.logicalBytes - a.size.logicalBytes) * (order === "从大到小" ? 1 : -1))
  const current = apps.find(a => a.id === id) ?? apps[0]
  const queue = data.apps.filter(a => selection.selected.has(a.id))
  const leftovers = data.leftovers.filter(l => l.appId === current?.id)
  return <section className="list">
    <Tabs options={["全部", ...Object.values(sources)]} value={source} change={setSource} />
    <div className="tools">
      <Filter value={query} change={setQuery} placeholder="搜索应用或发布商" />
      <span>{apps.length} 个应用</span><div className="spacer" />
      <CustomSelect label="估算占用" options={["从大到小", "从小到大"]} value={order} onChange={setOrder} />
    </div>
    <Table count={apps.length} headings={["", "应用名称", "发布商", "版本", "来源", "#估算占用", "风险"]}>
      {apps.map(a => {
        const item = application(a)
        return <tr key={a.id} aria-selected={a === current} onClick={() => setId(a.id)}>
          <td><Pick item={item} selection={selection} /></td>
          <Name name={a.name} choose={() => setId(a.id)}>{a.wsl !== "none" && <span className="badge"><LockKeyhole />WSL</span>}</Name>
          <td>{a.publisher || "—"}</td><td>{a.version || "—"}</td>
          <td><span className="badge">{sources[a.source]}</span></td>
          <td className="num">{bytes(a.size.logicalBytes)}</td><td><Risk risk={item.risk} /></td>
        </tr>
      })}
    </Table>
    {current && <section className="detail">
      <div className="row"><h3>{current.name}</h3>{current.requiresAdmin && <Admin />}
        {application(current).reason ? <strong>{application(current).reason}</strong> : "交互式卸载"}
        <div className="spacer" /><b>关联残留 · {leftovers.length}</b></div>
      <Path key={current.id} path={current.installLocation ?? ""} />
      {leftovers.map(({ candidate: c }) => {
        const item = candidate(c, application(current).reason)
        return <div className="entry" key={c.id}>
          <div className="row"><Pick item={item} selection={selection} /><b>{item.name}</b>
            <Risk risk={item.risk} />{item.admin && <Admin />}{bytes(item.allocatedBytes)}
            <strong>{item.reason}</strong></div>
          <Path path={item.path} />证据 · {c.evidence.join(" · ") || "未提供"}
        </div>
      })}
    </section>}
    <div className="queue"><ListOrdered />卸载队列 ({queue.length})　{queue.map(a => a.name).join(" → ") || "尚未勾选应用"}</div>
  </section>
}

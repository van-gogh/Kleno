// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from "react"
import { Database, FileStack, HardDrive, ListFilter, ScanSearch } from "lucide-react"
import type { CandidateItem, CleanScanSnapshot } from "../types/kleno"
import { ipc } from "../lib/ipc"
import { Admin, Filter, Name, Path, Pick, Risk, Table, Tabs, type Selection } from "../components/Controls"
import { CustomSelect } from "../components/CustomSelect"
import { bytes, candidate, matches, risks } from "../components/review"

export const categories = ["临时文件", "浏览器缓存", "软件缓存", "开发缓存", "构建产物", "隐私痕迹"]

function Locks({ id }: { id: string }) {
  const [result, setResult] = useState("")
  const [busy, setBusy] = useState(false)
  async function query() {
    setBusy(true)
    try {
      const rows = await ipc.queryFileLocks(id)
      setResult(rows.map(r => r.processName + " (PID " + r.pid + ") " + (r.serviceName ?? "")).join("、") || "未报告占用进程")
    } catch { setResult("查询失败，请重试") }
    finally { setBusy(false) }
  }
  return <div className="row"><span role="status">{result}</span>
    <button disabled={busy} onClick={query}><ScanSearch />{busy ? "查询中" : "查看占用进程"}</button></div>
}

function Detail({ item }: { item: CandidateItem }) {
  const info = candidate(item)
  return <section className="detail">
    <div className="row"><h3>{item.displayName}</h3><Risk risk={info.risk} />{item.requiresAdmin && <Admin />}
      <div className="spacer" /><Locks key={item.id} id={item.id} /></div>
    <Path key={info.path} path={info.path} />
    <div>规则依据 · {item.ruleVersion}　{item.evidence.join(" · ") || "未提供"}
      {info.reason && <strong>　限制 · {info.reason}</strong>}</div>
  </section>
}

export function CleanPage({ data, selection }: { data: CleanScanSnapshot, selection: Selection }) {
  const [category, setCategory] = useState("全部")
  const [risk, setRisk] = useState("全部")
  const [query, setQuery] = useState("")
  const [id, setId] = useState("")
  const groups = new Map<string, string[]>()
  for (const group of data.categories) {
    for (const key of group.candidateIds) groups.set(key, [...(groups.get(key) ?? []), group.title])
  }
  const options = [...new Set(["全部", ...categories, ...data.categories.map(g => g.title)])]
  useEffect(() => { setCategory("全部") }, [data])
  const rows = data.candidates.filter(c =>
    (category === "全部" || groups.get(c.id)?.includes(category)) &&
    (risk === "全部" || risks[candidate(c).risk] === risk) &&
    matches(query, c.displayName, c.displayPath, ...c.evidence))
  const current = rows.find(c => c.id === id) ?? rows[0]
  const total = (field: "logicalBytes" | "allocatedBytes" | "reclaimableBytes") =>
    bytes(rows.reduce((n, c) => n + c.size[field], 0))

  return <>
    <div className="metrics">
      <div><FileStack /><span>匹配项目</span><b>{rows.length}</b></div>
      <div><HardDrive /><span>实占大小</span><b>{total("allocatedBytes")}</b></div>
      <div><Database /><span>逻辑大小</span><b>{total("logicalBytes")}</b></div>
      <div><ListFilter /><span>预计可回收</span><b>{total("reclaimableBytes")}</b></div>
    </div>
    <section className="list">
      <Tabs options={options} value={category} change={setCategory} />
      <div className="tools">
        <Filter value={query} change={setQuery} placeholder="搜索名称、路径或用途" />
        <div className="spacer" />
        <CustomSelect label="风险" options={["全部", ...Object.values(risks)]} value={risk} onChange={setRisk} />
      </div>
      <Table count={rows.length} headings={["", "项目名称", "用途 / 说明", "风险", "#实占", "#逻辑", "修改时间", "权限"]}>
        {rows.map(c => {
          const item = candidate(c)
          const purpose = c.evidence.join(" · ") || groups.get(c.id)?.join("、") || "—"
          return <tr key={c.id} aria-selected={c === current} onClick={() => setId(c.id)}>
            <td><Pick item={item} selection={selection} /></td>
            <Name name={item.name} choose={() => setId(c.id)} />
            <td className="purpose" title={purpose}><span>{purpose}</span></td>
            <td><Risk risk={item.risk} /></td>
            <td className="num">{bytes(item.allocatedBytes)}</td><td className="num">{bytes(item.logicalBytes)}</td>
            <td title="扫描接口未提供修改时间">—</td><td>{item.admin ? <Admin /> : "普通"}</td>
          </tr>
        })}
      </Table>
      {current && <Detail key={data.generation} item={current} />}
    </section>
  </>
}

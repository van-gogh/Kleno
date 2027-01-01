// SPDX-License-Identifier: GPL-3.0-or-later
import { useLayoutEffect, useRef, useState } from "react"
import { Boxes, ChevronDown, ChevronLeft, ChevronRight, ChevronUp, Folder, Globe, Hammer, History, Package, RefreshCw, X } from "lucide-react"
import { Empty, Feedback, Filter, Pick, RefreshNote, Risk } from "./Controls"
import { CandidateDetail } from "./CandidateDetail"
import { bytes, candidate, matches, risks } from "./review"
import { ModeBadge } from "./TopBar"
import { CustomSelect } from "./CustomSelect"
import type { Scan, Selection } from "./useSnapshots"
import type { CleanModel } from "./cleanModel"

const icons = [Folder,Globe,Package,Boxes,Hammer,History]
export function CleanResults({ scan,selection,model,full,close,confirm }: {
  scan:Scan<"clean">, selection:Selection, model:CleanModel, full:boolean, close:()=>void, confirm:()=>void
}) {
  const [query,setQuery] = useState("")
  const [category,setCategory] = useState<string | null>(null)
  const [risk,setRisk] = useState("全部风险")
  const [expanded,expand] = useState(new Set<string>())
  const [pages,paginate] = useState<Record<string,number>>({})
  const [active,choose] = useState("")
  const [closed,collapse] = useState(new Set<string>())
  const title = useRef<HTMLHeadingElement>(null)
  const last = useRef<HTMLElement | null>(null)
  useLayoutEffect(() => {
    if (full) (last.current?.offsetWidth ? last.current : title.current)?.focus({preventScroll:true})
  },[full])
  const { rows,groups,total,count } = model
  const { items,blocked } = selection
  const shown = groups.filter(g => category===null || category===g.id)
    .map(g => ({...g,list:g.list.filter(c => (risk==="全部风险" || risks[c.risk]===risk) &&
      matches(query,c.displayName,c.displayPath,...c.evidence))})).filter(g => g.list.length)
  const matched = new Set(shown.flatMap(g => g.list)).size
  const selectedTotal = (field:"allocatedBytes"|"logicalBytes") => items.some(i => i.source==="clean")
    ? bytes(items.reduce((sum,c) => sum+(c[field]??0),0)) : items.length?"不适用":"0 B"
  function reset() { choose(""); paginate({}); collapse(new Set()) }
  const sum = (field:"allocatedBytes"|"logicalBytes") => bytes(rows.reduce((n,c) => n+c.size[field],0))
  return <section hidden={!full} className="results" onFocus={e => {
    if (!e.target.closest(".back")) last.current=e.target
  }}>
    <div className="results-head row">
      <h1 tabIndex={-1} ref={title}>扫描结果</h1>
      <span>{rows.length} 项　实占 {sum("allocatedBytes")}　逻辑 {sum("logicalBytes")}</span>
      <span className="estimate">预计可回收 {bytes(total(rows))}</span>
      <div className="push"><ModeBadge/></div>
      <button disabled={scan.pending} onClick={scan.run}><RefreshCw/>重新扫描</button>
      <button className="back" aria-label="返回扫描汇总" onClick={close}><X/></button>
    </div>
    <div className="row filters">
      <Filter value={query} change={s => { setQuery(s); reset() }} placeholder="搜索名称、路径或依据"/>
      <CustomSelect label="分类" value={groups.find(g => g.id===category)?.name ?? "全部分类"} options={["全部分类",...groups.map(g => g.name)]}
        onChange={s => { setCategory(groups.find(g => g.name===s)?.id ?? null); reset() }}/>
      <CustomSelect label="风险" value={risk} options={["全部风险",...Object.values(risks)]}
        onChange={s => { setRisk(s); reset() }}/>
      <small>匹配 {matched} 项 · 可核对共 {count} 项</small>
      <div className="push"><RefreshNote scan={scan}/></div>
    </div>
    {scan.stale && <Feedback scan={scan}/>}
    <div className="scroll groups">
      {!rows.length ? <Empty>本次未返回候选项</Empty> : !matched ? <Empty reset={() => {
        setQuery(""); setCategory(null); setRisk("全部风险"); reset()
      }}/> : !count && <p className="medium">所有候选项均已锁定</p>}
      {shown.map(({id,name,list},i) => {
        const open = query.trim() ? !closed.has(id) : expanded.has(id)
        const page = pages[id] ?? 0
        const Icon = icons[i%icons.length]
        return <section key={id} className="group">
          <button className="group-head" aria-expanded={open} onClick={() => {
            const next = new Set(query.trim()?closed:expanded)
            if (!next.delete(id)) next.add(id)
            if (query.trim()) collapse(next)
            else expand(next)
            choose("")
          }}>
            {open?<ChevronDown/>:<ChevronRight/>}<Icon/><b className="ellipsis">{name}</b>
            <small>{list.length} 项</small><span className="push estimate">{bytes(total(list))}</span>
          </button>
          {open && <>
            <div className="clean-grid labels"><span/><span>名称与用途</span><span>风险与限制</span>
              <span>实占</span><span className="logical">逻辑</span><span>预计可回收</span><span/></div>
            {list.slice(page*100,page*100+100).map((c,j) => {
              const key = JSON.stringify([id,c.id,j])
              const reason = blocked.get(c.id)
              const toggle = () => choose(active===key?"":key)
              return <div key={key}>
                <div className="clean-grid">
                  <Pick item={candidate(c)} selection={selection}/>
                  <button className="name" onClick={toggle} aria-expanded={key===active} data-detail>
                    <b>{c.displayName}</b><small>{c.evidence.join(" · ")}</small></button>
                  <div className="restriction"><Risk risk={c.risk}/>{c.requiresAdmin && " · 管理员"}
                    {reason && <small>{reason}</small>}</div>
                  <span>{bytes(c.size.allocatedBytes)}</span>
                  <span className="logical">{bytes(c.size.logicalBytes)}</span>
                  <span>{bytes(c.size.reclaimableBytes)}{reason && "（受限）"}</span>
                  <button onClick={toggle} aria-expanded={key===active}>
                    {key===active?<>收起<ChevronUp/></>:<>详情<ChevronDown/></>}</button>
                </div>
                {key===active && full && <CandidateDetail item={c} reason={reason} stale={scan.stale}/>}
              </div>
            })}
            {list.length>100 && <div className="row pager">
              <button disabled={!page} aria-label="上一页" onClick={() => paginate({...pages,[id]:page-1})}><ChevronLeft/></button>
              {page+1} / {Math.ceil(list.length/100)}
              <button disabled={(page+1)*100>=list.length} aria-label="下一页"
                onClick={() => paginate({...pages,[id]:page+1})}><ChevronRight/></button></div>}
          </>}
        </section>
      })}
    </div>
    <footer className="row">
      <div><div className="row"><b aria-live="polite">跨页已选 {items.length} 项</b>
        {(["low","medium"] as const).map(r => <Risk key={r} risk={r} count={items.filter(i => i.risk===r).length}/>)}
        <span>实占 {selectedTotal("allocatedBytes")}　逻辑 {selectedTotal("logicalBytes")}</span></div>
        <small>估值尚未释放 · 同卷隔离不会立即释放空间</small></div>
      <button className="push" disabled={!items.length} onClick={selection.clear}>清空勾选</button>
      <button className="primary" disabled={!items.length} onClick={confirm}>核对清单</button>
    </footer>
  </section>
}

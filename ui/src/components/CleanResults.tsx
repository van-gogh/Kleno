// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react"
import { Boxes, ChevronDown, ChevronLeft, ChevronRight, ChevronUp, Folder, Globe, Hammer, History, Package, RefreshCw, X } from "lucide-react"
import { Capacity, Empty, Impact, Feedback, Filter, Pick, RefreshNote, Risk } from "./Controls"
import { CandidateDetail } from "./CandidateDetail"
import { bytes, candidate, risks } from "./review"
import { ModeBadge } from "./TopBar"
import { CustomSelect } from "./CustomSelect"
import type { Scan, Selection } from "./useSnapshots"
import { outside, impact } from "./policy"
import { useAnchor } from "./useAnchor"
import { suffixes, type CleanModel } from "./cleanModel"

const icons:Record<string,typeof Folder> = {temp:Folder,browser:Globe,app:Package,packages:Boxes,build:Hammer,
  privacy:History,editor:Package,installer:Package,bytecode:Hammer,dependency:Boxes,"browser-runtime":Globe}
const system="系统级，仅查看"
export function CleanResults({ scan,selection,model,full,close,confirm }: {
  scan:Scan<"clean">, selection:Selection, model:CleanModel, full:boolean, close:()=>void, confirm:()=>void
}) {
  const [query,setQuery] = useState("")
  const [category,setCategory] = useState<string | null>(null)
  const [risk,setRisk] = useState("全部风险")
  const [expanded,expand] = useState(new Set<string>())
  const [pages,paginate] = useState<Record<string,number>>({})
  const { active,choose,toggle }=useAnchor<string>()
  const [top,showTop]=useState(false)
  const [hidden,inspect]=useState<Set<string>>()
  const [previewPage,turn]=useState(0)
  const [announcement,say]=useState("")
  const [closed,collapse] = useState(new Set<string>())
  const title = useRef<HTMLHeadingElement>(null)
  const last = useRef<HTMLElement | null>(null)
  useLayoutEffect(() => {
    if (full) (last.current?.offsetWidth ? last.current : title.current)?.focus({preventScroll:true})
  },[full])
  const { rows,groups,total,count } = model
  const { items,blocked } = selection
  const baseline=useRef(model.maximum)
  const normal=useMemo(()=>{
    const q=query.trim().toLowerCase()
    const filtered=top ? [{id:"top",name:"低风险前 10 项（按预计量）",list:model.top}] :
      groups.filter(g=>category===null || category===g.id)
        .map(g=>({...g,list:g.list.filter(c=>(risk==="全部风险" || risks[c.risk]===risk ||
          risk===system && c.requiresAdmin) && model.fields.get(c)!.includes(q))})).filter(g=>g.list.length)
    const ids=new Set<string>()
    for(const group of filtered)for(const c of group.list)ids.add(c.id)
    return {filtered,ids}
  },[groups,query,risk,category,top,model])
  const omitted=outside(items,normal.ids)
  const shown=useMemo(()=>{
    const groups=hidden?[{id:"hidden",name:"筛选外已选",list:rows.filter(c=>hidden.has(c.id) && selection.selected.has(c.id))}]:normal.filtered
    return groups.map(g=>({...g,suffix:suffixes(g.list),amount:total(g.list)}))
  },[normal,hidden,rows,total,hidden && selection.selected])
  const matched=hidden?shown[0].list.length:normal.ids.size
  const selected=items.filter(i=>i.source==="clean")
  const totals=impact(selected)
  const allocated=selected.length?bytes(selected.reduce((s,i)=>s+i.allocatedBytes!,0)):"不适用"
  const summary="已选 "+items.length+" 项，清理 "+selected.length+" 项，实占 "+
    allocated
  useEffect(()=>{
    if(!full)return
    const timer=setTimeout(()=>say(summary),240)
    return ()=>clearTimeout(timer)
  },[summary,full])
  function reset() { choose(undefined); paginate({}); collapse(new Set()); inspect(undefined); showTop(false) }
  const special=!!hidden||top
  return <section hidden={!full} className="results" onFocus={e => {
    if (!e.target.closest(".back")) last.current=e.target
  }}>
    <div className="results-head row">
      <h1 tabIndex={-1} ref={title}>扫描结果</h1>
      <div className="results-summary">
        <span>{rows.length} 项 · 实占 {bytes(model.allocated)} · 逻辑 {bytes(model.logical)}</span>
        <Impact totals={count?{reclaimableBytes:model.estimate,immediateReleaseBytes:0}:undefined}/>
      </div>
      <div className="push"><ModeBadge/></div>
      <button disabled={scan.pending} onClick={scan.run}><RefreshCw/>重新扫描</button>
      <button className="back" aria-label="返回扫描汇总" onClick={close}><X/></button>
    </div>
    <div className="row filters">
      <div className="row filter-inputs" inert={special}><Filter value={query} change={s => { setQuery(s); reset() }} placeholder="搜索名称、路径或依据"/>
      <CustomSelect label="分类" value={groups.find(g => g.id===category)?.name ?? "全部分类"} options={["全部分类",...groups.map(g => g.name)]}
        onChange={s => { setCategory(groups.find(g => g.name===s)?.id ?? null); reset() }}/>
      <CustomSelect label="风险" value={risk} options={["全部风险",...Object.values(risks),system]}
        onChange={s => { setRisk(s); reset() }}/>
      </div>
      {!hidden && <button className="soft" aria-pressed={top} onClick={()=>{showTop(!top);choose(undefined)}}>
        {top?"返回原筛选":"低风险前 10 项（按预计量）"}</button>}
      <small>匹配 {matched} 项 · 可核对共 {count} 项</small>
      <div className="push"><RefreshNote scan={scan}/></div>
    </div>
    {scan.stale && <Feedback scan={scan}/>}
    <div className="scroll groups">
      {!rows.length ? <Empty>本次未返回候选项</Empty> : !matched && hidden?<Empty>筛选外已无勾选</Empty>:!matched ? <Empty reset={() => {
        setQuery(""); setCategory(null); setRisk("全部风险"); reset()
      }}/> : !count && <p className="medium">所有候选项均已锁定</p>}
      {shown.map(({id,name,list,suffix,amount}) => {
        const open = special || (query.trim() ? !closed.has(id) : expanded.has(id))
        const page = special?Math.min(previewPage,Math.max(0,Math.ceil(list.length/100)-1)):pages[id] ?? 0
        const move=(page:number)=>{choose(undefined); if(special)turn(page);else paginate({...pages,[id]:page})}
        const Icon = icons[id] ?? Boxes
        return <section key={id} className="group">
          <button className="group-head" disabled={special} aria-expanded={open} onClick={() => {
            const next = new Set(query.trim()?closed:expanded)
            if (!next.delete(id)) next.add(id)
            if (query.trim()) collapse(next)
            else expand(next)
            choose(undefined)
          }}>
            {open?<ChevronDown/>:<ChevronRight/>}<Icon/><b className="ellipsis">{name}</b>
            <small>{list.length} 项</small><span className="push"/>
            {baseline.current>0&&!special&&<span className="volume" aria-hidden><i style={{width:Math.min(100,amount/baseline.current*100)+"%"}}/></span>}
            <span className="estimate">{list.some(c=>selection.available.has(c.id))?<Capacity value={amount}/>:"不适用"}</span>
          </button>
          {open && <>
            <div className="clean-grid labels"><span/><span>名称与用途</span><span>风险与限制</span>
              <span>实占</span><span className="logical">逻辑</span><span>预计可回收</span><span/></div>
            {list.slice(page*100,page*100+100).map((c,j) => {
              const key = JSON.stringify([id,c.id,j])
              const reason = blocked.get(c.id)
              const detail = toggle(key)
              return <div key={key}>
                <div className="clean-grid">
                  <Pick explain={detail} item={candidate(c)} selection={selection}/>
                  <button className="name" onClick={detail} aria-expanded={key===active} data-detail>
                    <b>{c.displayName}</b><small className={suffix.has(c)?"suffix":""}>{suffix.get(c) || c.evidence.join(" · ")}</small></button>
                  <div className="restriction"><Risk risk={c.risk}/>
                    {reason && <small>{reason}</small>}</div>
                  <Capacity value={c.size.allocatedBytes}/>
                  <span className="logical"><Capacity value={c.size.logicalBytes}/></span>
                  <Capacity value={c.size.reclaimableBytes}/>
                  <button onClick={detail} aria-expanded={key===active}>
                    {key===active?<>收起<ChevronUp/></>:<>详情<ChevronDown/></>}</button>
                </div>
                {key===active && full && <CandidateDetail selection={selection} item={c} reason={reason} stale={scan.stale}/>}
              </div>
            })}
            {list.length>100 && <div className="row pager">
              <button disabled={!page} aria-label="上一页" onClick={() => move(page-1)}><ChevronLeft/></button>
              {page+1} / {Math.ceil(list.length/100)}
              <button disabled={(page+1)*100>=list.length} aria-label="下一页"
                onClick={() => move(page+1)}><ChevronRight/></button></div>}
          </>}
        </section>
      })}
    </div>
    <footer className="row">
      <div>
        <span className="sr" aria-live="polite" aria-atomic="true">{announcement}</span>
        <div className="row"><b>清理 {selected.length}</b>
          {(hidden || omitted.size>0) && <button className="link" onClick={()=>{
            inspect(hidden?undefined:omitted); turn(0); choose(undefined)
          }}>{hidden?"返回原筛选":"其中筛选外 "+omitted.size}</button>}
          <b>启动项 {items.length-selected.length}</b>
          {(["low","medium"] as const).map(r=><Risk key={r} risk={r} count={items.filter(i=>i.risk===r).length}/>)}
          <span>实占 {allocated}　逻辑 {selected.length?bytes(selected.reduce((s,i)=>s+i.logicalBytes!,0)):"不适用"}</span>
        </div>
        <Impact totals={totals}/>
      </div>
      <button className="push" disabled={!items.length} onClick={selection.clear}>清空勾选</button>
      <button className="primary" disabled={!items.length} onClick={confirm}>核对清单</button>
    </footer>
  </section>
}

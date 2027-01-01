// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useMemo, useRef, useState } from "react"
import { ArrowLeft, ChevronRight, File, Folder, RefreshCw } from "lucide-react"
import type { DiskNode } from "../types/kleno"
import { ipc,preview } from "../lib/ipc"
import { can,errorHint } from "../components/policy"
import { useSession } from "../components/Session"
import { bytes } from "../components/review"
import { CopyButton, Empty, Feedback, Path, Tabs, Waiting } from "../components/Controls"
import { CustomSelect } from "../components/CustomSelect"
import { Treemap } from "../components/Treemap"
import { diskIndex, diskLevel, fields, type Metric, type Tile } from "../components/diskModel"
import { OpticalOrb } from "../components/OpticalOrb"
import type { Scan } from "../components/useSnapshots"

export function DiskPage({ scan }: { scan:Scan<"disk"> }) {
  return <section className="disk">
    <div className="disk-brand"><OpticalOrb tone="amber"/></div>
    {scan.status==="busy"?<Waiting scan={scan} disk/>:
      scan.data?<Explorer key={scan.version} scan={scan} nodes={scan.data.nodes}/>:
        <div className="map-side"><Feedback scan={scan} retry/></div>}
  </section>
}

function Explorer({ nodes,scan }: { nodes:DiskNode[],scan:Scan<"disk"> }) {
  const {info}=useSession()
  const [popup,pop]=useState<{node:DiskNode,x:number,y:number,from:HTMLElement}>()
  const [error,fail]=useState("")
  const menu=useRef<HTMLDivElement>(null)
  function context(e:React.MouseEvent|React.KeyboardEvent,node:DiskNode) {
    e.preventDefault()
    const from=e.currentTarget as HTMLElement
    const r=from.getBoundingClientRect()
    const x="clientX" in e?e.clientX:r.right
    const y="clientY" in e?e.clientY:r.top
    fail("")
    pop({node,x:Math.max(4,Math.min(x,innerWidth-268)),y:Math.max(4,Math.min(y,innerHeight-180)),from})
  }
  useEffect(()=>{
    if(!popup)return
    menu.current?.querySelector("button")?.focus({preventScroll:true})
    function outside(e:PointerEvent){if(!menu.current?.contains(e.target as Node))pop(undefined)}
    document.addEventListener("pointerdown",outside)
    return ()=>document.removeEventListener("pointerdown",outside)
  },[popup])
  const index = useMemo(() => diskIndex(nodes),[nodes])
  const [dir,setDir] = useState(index.initial)
  const [selected,select] = useState<DiskNode>()
  const [hovered,hover] = useState<Tile>()
  const [mode,modeTo] = useState("当前目录")
  const [metric,setMetric] = useState<Metric>("实占")
  const [limit,setLimit] = useState(80)
  const [showPath,show] = useState(false)
  const list = useRef<HTMLDivElement>(null)
  const level = useMemo(() => diskLevel(index.children.get(dir?.id ?? null) ?? [],metric,limit),[index,dir,metric,limit])
  const top = useMemo(() => diskLevel(nodes.filter(n => !n.isDirectory),metric,0).ranked.slice(0,10),[nodes,metric])
  const trail = index.trail(dir)
  const current = hovered ?? level.tiles.find(t => t.node===selected)
  const largest = mode==="最大文件"
  const ranked = largest?top:level.ranked
  const path = selected?.path || dir?.path || ""
  const more = level.tiles.find(t => !t.node)
  function visit(target?:DiskNode,focus?:DiskNode) {
    setDir(target)
    select(focus)
    setLimit(80)
    hover(undefined)
    modeTo("当前目录")
    show(false)
    requestAnimationFrame(() => {
      const el = list.current
      if (!el) return
      if (!focus) el.scrollTop=0
      const button = el.querySelector<HTMLElement>('[aria-pressed="true"]') ?? el.querySelector("button")
      button?.focus()
    })
  }
  const up = () => visit(trail.at(-2),dir)
  useEffect(() => {
    function back(e:KeyboardEvent) {
      if (!e.isComposing && e.altKey && e.key==="ArrowLeft" && list.current?.offsetWidth &&
        !document.querySelector("dialog[open]") && dir) { e.preventDefault(); up() }
    }
    window.addEventListener("keydown",back)
    return () => window.removeEventListener("keydown",back)
  })
  function open(node?:DiskNode,fromRank=false) {
    if (!node) { setLimit(n => n+80); hover(undefined); return }
    if (node.isDirectory) visit(node)
    else if (largest && fromRank) visit(index.trail(node).at(-2),node)
    else { select(node); show(true) }
  }
  const crumbs = trail.length>3 ? trail.slice(0,-2) : []
  return <>
    {popup && <div ref={menu} className="node-menu" style={{left:popup.x,top:popup.y}}
      onBlur={e=>{if(!e.currentTarget.contains(e.relatedTarget)&&e.relatedTarget)pop(undefined)}}
      onKeyDown={e=>{if(e.key==="Escape"){e.preventDefault();pop(undefined);popup.from.focus({preventScroll:true})}}}>
      <b className="ellipsis">{popup.node.name}</b>
      {!!popup.node.path && <CopyButton value={popup.node.path} showLabel/>}
      {popup.node.canReveal && !preview && !scan.stale && can(info,"revealInExplorer") &&
        <button onClick={async()=>{
          try {
            await ipc.revealInExplorer({source:"disk",id:popup.node.id,generation:scan.data!.generation})
            pop(undefined)
          } catch(err){fail(errorHint(err))}
        }}>在资源管理器中显示</button>}
      {error && <span role="alert">{error}</span>}
    </div>}
    <aside>
      <h2>{bytes(level.total)}</h2><small>{metric} · 直属 {level.ranked.length} 项</small>
      <Tabs options={["当前目录","最大文件"]} value={mode} change={modeTo}/>
      {largest && <small>本次扫描范围前 10 项</small>}
      <div className="scroll rank" ref={list} onKeyDown={e => {
        if (!["ArrowUp","ArrowDown"].includes(e.key)) return
        const all = [...e.currentTarget.querySelectorAll("button")]
        const i = all.indexOf(e.target as HTMLButtonElement)
        e.preventDefault()
        all[i+(e.key==="ArrowUp"?-1:1)]?.focus()
      }}>
        {ranked.map(n => {
          const highlight = () => hover(level.tiles.find(t => t.node===n) ??
            {node:n,name:n.name,value:level.value(n),color:""})
          return <button key={n.id} onContextMenu={e=>context(e,n)}
            onKeyDown={e=>{if(e.shiftKey&&e.key==="F10")context(e,n)}} aria-pressed={selected===n} className={hovered?.node===n?"hot":""}
            onFocus={highlight} onBlur={() => hover(undefined)} onPointerEnter={highlight} onPointerLeave={() => hover(undefined)}
            onClick={() => open(n,true)}>
            {n.isDirectory?<Folder/>:<File/>}
            <span><b className="ellipsis">{index.ungrouped.has(n.id)?"未归类 · ":""}{n.name}</b>
              <small>{bytes(level.value(n))}</small></span>
          </button>
        })}
        {!largest && more && <button onClick={() => open()}>{more.name}</button>}
      </div>
    </aside>
    <div className="map-side">
      <div className="row crumbs">
        <button disabled={!dir} aria-label="返回父层" onClick={up}><ArrowLeft/></button>
        <button onClick={() => visit()}>扫描范围</button>
        {!!crumbs.length && <CustomSelect label="上级目录" value="…" options={crumbs.map((n,i) => i+1+" "+n.name)}
          onChange={v => visit(crumbs[parseInt(v)-1])}/>}
        {trail.slice(crumbs.length).map(n => <button key={n.id} onClick={() => visit(n)}>
          <ChevronRight/><span className="ellipsis">{n.name}</span></button>)}
        <div className="push ellipsis">{current && <>{current.name}　{bytes(current.value)}</>}</div>
        <CustomSelect label="统计口径" options={Object.keys(fields)} value={metric}
          onChange={v => { setMetric(v as Metric); setLimit(80); hover(undefined) }}/>
        <button aria-label="刷新" disabled={scan.pending} onClick={scan.run}><RefreshCw/></button>
      </div>
      <Feedback scan={scan} retry/>
      <div className="map-box">
        {level.tiles.length?<Treemap menu={(e,t)=>context(e,t.node!)} tiles={level.tiles} active={current} hover={hover} open={t => open(t.node)}/>:
          <Empty>{!nodes.length?"本次未返回目录节点":!level.ranked.length?"未返回直属项目":"无有效面积，请切换统计口径"}</Empty>}
      </div>
      <div className="row disk-foot">{path ? <><Path key={path} path={path} compact={!showPath}/>
        <button className="push" onClick={() => show(!showPath)}>{showPath?"收起":"完整路径"}</button></>:
        <small>扫描范围 · 本次返回的用户目录节点，仅合计直属项</small>}</div>
    </div>
  </>
}

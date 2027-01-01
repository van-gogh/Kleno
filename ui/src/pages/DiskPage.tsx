// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useMemo, useRef, useState } from "react"
import { ArrowLeft, ChevronRight, File, Folder, FolderOpen } from "lucide-react"
import type { DiskNode, DiskScanSnapshot } from "../types/kleno"
import { Empty, Path, Tabs } from "../components/Controls"
import { Treemap, type Tile } from "../components/Treemap"
import { bytes } from "../components/review"

const metrics = { 实占大小: "allocatedBytes", 逻辑大小: "logicalBytes", 预计可回收: "reclaimableBytes" } as const
const colors = { 目录: "#3669a2", 程序: "#327978", 媒体: "#af5947", 文档: "#986c21", 压缩包: "#735e94", 其他: "#5b7184" }
function color(node: DiskNode) {
  if (node.isDirectory) return colors.目录
  if (/\.(dll|exe|msi|sys|js)$/i.test(node.name)) return colors.程序
  if (/\.(jpg|jpeg|gif|mp4|png|mov|mp3|wav)$/i.test(node.name)) return colors.媒体
  if (/\.(pdf|docx?|xlsx?|txt|pptx?|md)$/i.test(node.name)) return colors.文档
  if (/\.(zip|7z|rar|tar|gz|iso)$/i.test(node.name)) return colors.压缩包
  return colors.其他
}

export function DiskPage({ data }: { data: DiskScanSnapshot }) {
  const [metric, setMetric] = useState("实占大小")
  const field = metrics[metric as keyof typeof metrics]
  const [trail, setTrail] = useState<DiskNode[]>(() => {
    const roots = data.nodes.filter(n => !n.parentId)
    return roots.length === 1 && roots[0].isDirectory ? roots : []
  })
  const [limit, setLimit] = useState(80)
  const [id, setId] = useState<string | null>("")
  const parent = trail.at(-1)
  const { lookup, children } = useMemo(() => {
    const lookup = new Map(data.nodes.map(n => [n.id, n]))
    const children = new Map<string | null, DiskNode[]>()
    for (const n of data.nodes) {
      const key = n.parentId && lookup.has(n.parentId) ? n.parentId : null
      if (!children.has(key)) children.set(key, [])
      children.get(key)!.push(n)
    }
    return { lookup, children }
  }, [data])
  const largest = useMemo(() => data.nodes.filter(n => !n.isDirectory)
    .sort((a,b) => b.size[field] - a.size[field]).slice(0,10), [data, field])
  const { rows, tiles } = useMemo(() => {
    const compare = (a: DiskNode, b: DiskNode) => b.size[field] - a.size[field]
    const rows = [...(children.get(parent?.id ?? null) ?? [])].sort(compare)
    const visible = rows.filter(n => n.size[field] > 0)
    const tiles: Tile[] = visible.slice(0, limit).map(n => {
      const groups = new Map<string, number>()
      for (const child of children.get(n.id) ?? []) {
        const key = color(child)
        if (child.size[field]) groups.set(key, (groups.get(key) ?? 0) + child.size[field])
      }
      const parts = [...groups].map(([color, value]) => ({ color, value }))
      return { name: n.name, id: n.id, value: n.size[field], color: color(n), parts }
    })
    if (visible.length > limit) {
      tiles.push({ id: null, name: "其他 (" + (visible.length - limit) + ")",
        color: colors.其他, value: visible.slice(limit).reduce((s,n) => s + n.size[field], 0) })
      tiles.sort((a,b) => b.value - a.value)
    }
    return { rows, tiles }
  }, [children, parent, field, limit])
  const current = id === null ? undefined : lookup.get(id) ?? rows[0]
  const other = tiles.find(t => t.id === null)
  const tree = useRef<HTMLDivElement>(null)
  useEffect(() => {
    tree.current?.querySelector('[data-active=true]')?.scrollIntoView({ block: "nearest" })
  }, [current, field])
  function visit(path: DiskNode[]) {
    setTrail(path)
    setLimit(80)
    setId("")
  }
  function open(key: string | null) {
    if (key == null) { setLimit(limit + 80); setId(""); return }
    const n = lookup.get(key)
    if (n?.isDirectory) visit([...trail, n])
  }
  function locate(node: DiskNode) {
    const path: DiskNode[] = []
    let p = node.parentId
    while (p && lookup.has(p) && path.length < lookup.size) {
      const ancestor = lookup.get(p)!
      path.unshift(ancestor)
      p = ancestor.parentId
    }
    setTrail(path)
    const siblings = children.get(path.at(-1)?.id ?? null) ?? []
    setLimit(Math.max(80, siblings.filter(n => n.size[field] >= node.size[field]).length))
    setId(node.id)
  }
  function line(node: DiskNode, top = false) {
    const Icon = node.isDirectory ? Folder : File
    return <div key={node.id} className="node" data-active={node === current}>
      <button title={node.name} onClick={() => top ? locate(node) : setId(node.id)}>
        <Icon color={color(node)} /><span>{node.name}</span><small>{bytes(node.size[field])}</small>
      </button>
      {node.isDirectory && <button aria-label={"打开 " + node.name} onClick={() => open(node.id)}><ChevronRight /></button>}
    </div>
  }
  return <section className="list">
    <Tabs value={metric} options={Object.keys(metrics)} change={s => { setMetric(s); visit(trail) }} />
    <div className="tools crumbs">
      <button disabled={!parent} aria-label="返回" onClick={() => visit(trail.slice(0,-1))}><ArrowLeft /></button>
      <button className="quiet" onClick={() => visit([])}>此电脑</button>
      {trail.map((n,i) => <button key={n.id} className="quiet" onClick={() => visit(trail.slice(0,i+1))}>
        <ChevronRight />{n.name}</button>)}
    </div>
    <div className="disk">
      <div className="tree">
        <h3>目录 · {rows.length}</h3>
        <div className="scroll" ref={tree}>{rows.slice(0, limit).map(n => line(n))}
          {rows.length > limit && <button onClick={() => open(null)}>展开{other?.name ?? "更多"}</button>}</div>
        <h3>扫描范围内大文件 · Top 10</h3>
        <div className="scroll">{largest.map(n => line(n, true))}</div>
      </div>
      <div className="visual">
        {tiles.length ? <Treemap tiles={tiles} selected={current?.id ?? null} choose={setId} open={open} /> :
          <Empty>当前目录没有可绘制的大小数据</Empty>}
        <div className="legend">{Object.entries(colors).map(([label,c]) =>
          <span key={label}><i style={{ background: c }} />{label}</span>)}</div>
      </div>
    </div>
    <section className="detail">
      {current ? <>
        <div className="row"><h3>{current.name}</h3>{bytes(current.size[field])}<div className="spacer" />
          {current.isDirectory && <button onClick={() => open(current.id)}><FolderOpen />进入目录</button>}</div>
        <Path key={current.id} path={current.path} /></> :
        other ? <button onClick={() => open(null)}>展开{other.name}</button> : "暂无项目"}
    </section>
  </section>
}

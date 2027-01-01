// SPDX-License-Identifier: GPL-3.0-or-later
import type { DiskNode } from "../types/kleno"
export const fields = { 实占:"allocatedBytes", 逻辑:"logicalBytes", 预计可回收:"reclaimableBytes" } as const
export type Metric = keyof typeof fields
export type Tile = { node?:DiskNode, name:string, value:number, color:string }
export const colors = ["#8D6A56","#966D36","#7E6E7D","#877966","#B45A3C","#657E70"]

export function diskIndex(nodes:DiskNode[]) {
  const byId = new Map(nodes.map(n => [n.id,n]))
  const edges = new Map<string,string|null>()
  const ungrouped = new Set<string>()
  const children = new Map<string|null,DiskNode[]>()
  for (const n of nodes) {
    if (edges.has(n.id)) continue
    const chain = new Set<string>()
    let item:DiskNode | undefined = n
    while (item && !edges.has(item.id)) {
      chain.add(item.id)
      const parent:DiskNode | undefined = item.parentId==null?undefined:byId.get(item.parentId)
      const broken:boolean = item.parentId!==null && (!parent?.isDirectory || chain.has(item.parentId))
      if (broken) ungrouped.add(item.id)
      edges.set(item.id,broken?null:item.parentId)
      item = broken ? undefined : parent
    }
  }
  for (const node of nodes) {
    const key = edges.get(node.id) ?? null
    if (!children.has(key)) children.set(key,[])
    children.get(key)!.push(node)
  }
  const trail = (node?:DiskNode) => {
    const path:DiskNode[] = []
    while (node) {
      path.unshift(node)
      const id = edges.get(node.id)
      node = id==null?undefined:byId.get(id)
    }
    return path
  }
  const roots = children.get(null) ?? []
  const initial = roots.length===1 && roots[0].isDirectory && !ungrouped.size ? roots[0] : undefined
  return { initial, trail, ungrouped, children }
}

export function diskLevel(nodes:DiskNode[], metric:Metric, limit:number) {
  const value = (node:DiskNode) => node.size[fields[metric]]
  const ranked = nodes.slice().sort((a,b) => value(b)-value(a))
  const sum = (list:DiskNode[]) => list.reduce((s,n) => s+value(n),0)
  const positive = ranked.filter(n => value(n)>0)
  const tiles:Tile[] = positive.slice(0,limit).map((node,i) =>
    ({node,name:node.name,value:value(node),color:colors[i%colors.length]}))
  if (positive.length>limit) tiles.push({name:"其他 "+(positive.length-limit)+" 项",
    value:sum(positive.slice(limit)), color:colors[limit%colors.length]})
  return { ranked, total:sum(nodes), value, tiles }
}

export function inside(x:number,y:number,box:{x0:number,x1:number,y0:number,y1:number}) {
  const {x0,x1,y0,y1} = box
  const r = Math.min(6,(x1-x0)/2,(y1-y0)/2)
  if (r<=0) return false
  return Math.hypot(Math.max(x0+r-x,0,x-x1+r),Math.max(y0+r-y,0,y-y1+r))<=r
}

export function luminance(color:string) {
  const [r,g,b]=[1,3,5].map(i=>parseInt(color.slice(i,i+2),16)/255)
    .map(c=>c<=.04045?c/12.92:((c+.055)/1.055)**2.4)
  return .2126*r+.7152*g+.0722*b
}
export const ink=new Map(colors.map(color=>[color,luminance(color)>.179?"#000000":"#ffffff"]))

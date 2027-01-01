// SPDX-License-Identifier: GPL-3.0-or-later
import { hierarchy, treemap, treemapSquarify } from "d3-hierarchy"
import { useLayoutEffect, useMemo, useRef, useState } from "react"
import { bytes } from "./review"
import { colors, ink, inside, type Tile } from "./diskModel"

const nameFont='500 14px "Segoe UI Variable","Microsoft YaHei UI",sans-serif'
const sizeFont='500 13px "Segoe UI Variable","Microsoft YaHei UI",sans-serif'

function fit(ctx:CanvasRenderingContext2D, text:string, width:number) {
  if (ctx.measureText(text).width<=width) return text
  const chars = Array.from(text)
  let low=0, high=chars.length
  while (low<high) {
    const n = Math.ceil((low+high)/2)
    if (ctx.measureText(chars.slice(0,n).join("")+"…").width<=width) low=n
    else high=n-1
  }
  return chars.slice(0,low).join("")+"…"
}

export function Treemap({ tiles,active,hover,open,menu }: {
  tiles:Tile[],active?:Tile,hover:(t?:Tile)=>void,open:(t:Tile)=>void,menu:(e:React.MouseEvent,t:Tile)=>void
}) {
  const canvas = useRef<HTMLCanvasElement>(null)
  const [{ w,h,dpi },size] = useState({w:0,h:0,dpi:1})
  useLayoutEffect(() => {
    const el = canvas.current!
    let mq:MediaQueryList
    function resize() {
      mq?.removeEventListener("change",resize)
      mq = matchMedia("(resolution: "+devicePixelRatio+"dppx)")
      mq.addEventListener("change",resize)
      size({w:el.clientWidth,h:el.clientHeight,dpi:devicePixelRatio})
    }
    const ro = new ResizeObserver(resize)
    ro.observe(el)
    resize()
    return () => { ro.disconnect(); mq.removeEventListener("change",resize) }
  },[])
  const boxes = useMemo(() => {
    const container = { name:"", value:0, color:"" }
    const root = hierarchy<Tile>(container,n => n===container?tiles:null).sum(t => t.value)
    const gap = w<900?3:4
    const rects = treemap<Tile>().tile(treemapSquarify).size([w,h]).paddingInner(gap)(root).children ?? []
    const used = new Map<Tile,string>()
    return rects.map((rect,i) => {
      const neighbors = rects.slice(0,i).filter(other =>
        Math.max(rect.x0,other.x0)-Math.min(rect.x1,other.x1)<=gap+.01 &&
        Math.max(rect.y0,other.y0)-Math.min(rect.y1,other.y1)<=gap+.01)
      const color = colors.map((_,j) => colors[(i+j)%colors.length])
        .find(c => neighbors.every(n => used.get(n.data)!==c)) ?? rect.data.color
      used.set(rect.data,color)
      return { ...rect, color }
    })
  },[tiles,w,h])
  useLayoutEffect(() => {
    const el = canvas.current!
    el.width = Math.round(w*dpi)
    el.height = Math.round(h*dpi)
    const ctx = el.getContext("2d")
    if (!ctx) return
    ctx.scale(dpi,dpi)
    ctx.textAlign="center"
    ctx.textBaseline="middle"
    for (const {data,color,x0,y0,x1,y1} of boxes) {
      const width=x1-x0, height=y1-y0, x=(x0+x1)/2, y=(y0+y1)/2
      if (width<1 || height<1) continue
      ctx.save()
      ctx.beginPath()
      ctx.roundRect(x0,y0,width,height,Math.min(6,width/2,height/2))
      ctx.clip()
      ctx.fillStyle=color
      ctx.fill()
      const shade=ctx.createLinearGradient(0,y0,0,y1)
      shade.addColorStop(0,"rgba(255,255,255,0.025)")
      shade.addColorStop(1,"rgba(0,0,0,0.105)")
      ctx.fillStyle=shade
      ctx.fillRect(x0,y0,width,height)
      ctx.fillStyle="rgba(255,255,255,0.13)"
      ctx.fillRect(x0,y0,width,1)
      if (width>=32 && height>=24) {
        const room=width-10
        const value=bytes(data.value)
        ctx.font=sizeFont
        const both=height>=48 && ctx.measureText(value).width<=room
        ctx.fillStyle=ink
        ctx.font=nameFont
        const label=fit(ctx,data.name,room)
        if(label!=="…") {
          ctx.fillText(label,x,y-(both?11:0))
          if (both) {
            ctx.font=sizeFont
            ctx.fillText(value,x,y+11)
          }
        }
      }
      ctx.restore()
    }
  },[boxes,w,h,dpi])
  const frame=useRef(0)
  useLayoutEffect(()=>()=>cancelAnimationFrame(frame.current),[boxes])
  const target=boxes.find(b=>b.data===active)
  const hit = (e:React.MouseEvent) => {
    const r=e.currentTarget.getBoundingClientRect()
    return boxes.find(b => inside((e.clientX-r.left)*w/r.width,(e.clientY-r.top)*h/r.height,b))?.data
  }
  return <><canvas ref={canvas} aria-hidden="true" className="map"
    onContextMenu={e=>{const t=hit(e);if(t?.node) menu(e,t)}}
    onPointerMove={e=>{
      const t=hit(e)
      cancelAnimationFrame(frame.current)
      frame.current=requestAnimationFrame(()=>hover(t))
    }} onPointerLeave={() => {cancelAnimationFrame(frame.current);hover()}}
    onClick={e => { const tile=hit(e); if (tile && e.detail===1) open(tile) }}/>
    {target && <i className="map-focus" style={{left:target.x0,top:target.y0,width:target.x1-target.x0,
      height:target.y1-target.y0,borderColor:ink}}/>}</>
}

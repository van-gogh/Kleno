// SPDX-License-Identifier: GPL-3.0-or-later
import { hierarchy, treemap, treemapSquarify } from "d3-hierarchy"
import { useLayoutEffect, useMemo, useRef, useState } from "react"
import { bytes } from "./review"

export interface Tile {
  id: string | null
  name: string
  value: number
  color: string
  parts?: { color: string, value: number }[]
}

export function Treemap({ tiles, selected, choose, open }: {
  tiles: Tile[], selected: string | null, choose: (id: string | null) => void, open: (id: string | null) => void
}) {
  const canvas = useRef<HTMLCanvasElement>(null)
  const [size, setSize] = useState({ width: 0, height: 0, ratio: 1 })
  const [hover, setHover] = useState<{ tile: Tile, x: number, y: number }>()
  const { width, height, ratio } = size
  useLayoutEffect(() => {
    const el = canvas.current!
    function resize() {
      setSize({ width: el.clientWidth, height: el.clientHeight, ratio: window.devicePixelRatio || 1 })
    }
    const observer = new ResizeObserver(resize)
    observer.observe(el)
    window.addEventListener("resize", resize)
    return () => { observer.disconnect(); window.removeEventListener("resize", resize) }
  }, [])
  const rects = useMemo(() => layout(tiles, width, height), [tiles, width, height])

  useLayoutEffect(() => {
    const el = canvas.current!
    el.width = Math.round(width * ratio)
    el.height = Math.round(height * ratio)
    const ctx = el.getContext("2d")!
    ctx.scale(ratio, ratio)
    for (const { data, x0, y0, x1, y1 } of rects) {
      const w = x1 - x0, h = y1 - y0
      if (w < 1 || h < 1) continue
      ctx.fillStyle = data.color
      ctx.fillRect(x0, y0, w, h)
      if (data.parts?.length && w > 65 && h > 70) {
        const parts = data.parts.map(p => ({ ...p, id: null, name: "" })).sort((a,b) => b.value - a.value)
        for (const part of layout(parts, w, h - 44)) {
          ctx.fillStyle = part.data.color
          ctx.fillRect(x0 + part.x0, y0 + 44 + part.y0, part.x1 - part.x0, part.y1 - part.y0)
        }
      }
      const shade = ctx.createLinearGradient(x0, y0, x0, y1)
      shade.addColorStop(0, "#ffffff25")
      shade.addColorStop(1, "#00183338")
      ctx.fillStyle = shade
      ctx.fillRect(x0, y0, w, h)
      if (w < 42 || h < 24) continue
      ctx.save()
      ctx.beginPath()
      ctx.rect(x0 + 5, y0, w - 12, h)
      ctx.clip()
      ctx.fillStyle = "white"
      ctx.font = "600 13px Segoe UI, Microsoft YaHei UI"
      const short = data.name.slice(0, 5) + "…"
      const label = ctx.measureText(data.name).width <= w - 16 ? data.name : short
      const fits = ctx.measureText(label).width <= w - 16
      if (fits) ctx.fillText(label, x0 + 8, y0 + 18)
      ctx.font = "12px Segoe UI"
      const amount = bytes(data.value)
      if ((!fits || h > 46) && ctx.measureText(amount).width <= w - 16) {
        ctx.fillText(amount, x0 + 8, y0 + (fits ? 36 : 18))
      }
      ctx.restore()
    }
  }, [rects, width, height, ratio])

  const frame = useRef(0)
  useLayoutEffect(() => {
    setHover(undefined)
    return () => cancelAnimationFrame(frame.current)
  }, [rects])
  function hit(x: number, y: number) {
    return rects.find(r => x >= r.x0 && x < r.x1 && y >= r.y0 && y < r.y1)?.data
  }
  return <div className="map">
    <canvas ref={canvas} aria-label="磁盘占用矩形图，可在目录列表中选择或打开项目"
      onPointerMove={e => {
        const { offsetX: x, offsetY: y } = e.nativeEvent
        cancelAnimationFrame(frame.current)
        frame.current = requestAnimationFrame(() => {
          const tile = hit(x, y)
          setHover(tile && { tile, x, y })
        })
      }}
      onPointerLeave={() => { cancelAnimationFrame(frame.current); setHover(undefined) }}
      onClick={e => { const tile = hit(e.nativeEvent.offsetX, e.nativeEvent.offsetY); if (tile) choose(tile.id) }}
      onDoubleClick={e => { const tile = hit(e.nativeEvent.offsetX, e.nativeEvent.offsetY); if (tile) open(tile.id) }} />
    {rects.filter(r => r.data.id === selected || r.data === hover?.tile).map(r =>
      <div key={r.data.id} className="outline" style={{ left: r.x0, top: r.y0, width: r.x1-r.x0, height: r.y1-r.y0 }} />)}
    {hover && <div className="tip" style={{ left: Math.max(0, Math.min(hover.x + 12, width - 198)),
      top: hover.y > height - 76 ? hover.y - 72 : hover.y + 12 }}>
      <b>{hover.tile.name}</b>{bytes(hover.tile.value)}</div>}
  </div>
}

function layout(tiles: Tile[], width: number, height: number) {
  const container = { name: "", id: null, value: 0, color: "" }
  const root = hierarchy<Tile>(container, d => d === container ? tiles : null).sum(t => t.value)
  return treemap<Tile>().tile(treemapSquarify).size([width, height]).paddingInner(2)(root).children ?? []
}

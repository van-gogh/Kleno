// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useRef } from "react"
import { useSession } from "./Session"
import { material, ribbon, type Tone } from "./optics"

const tau = 2*Math.PI
export function OpticalOrb({ tone, busy=false }: { tone: Tone, busy?: boolean }) {
  const {reduced}=useSession()
  const ref = useRef<HTMLCanvasElement>(null)
  useEffect(() => {
    const el = ref.current!
    const ctx = el.getContext("2d")
    if (!ctx) return
    const small = tone === "gold" || tone === "amber"
    const a = busy ? -.38 : -.58, b = 2.08, orbit = .4
    let base: HTMLCanvasElement, bands: HTMLCanvasElement[]
    let dpi: MediaQueryList
    function paint() {
      const d = base.width
      ctx!.setTransform(1,0,0,1,el.width/2,el.height/2)
      ctx!.clearRect(-d,-d,d*2,d*2)
      ctx!.drawImage(base,-d/2,-d/2)
      ctx!.save()
      ctx!.beginPath()
      ctx!.arc(0,0,d*.496,0,tau)
      ctx!.clip()
      ctx!.globalCompositeOperation = "screen"
      bands.forEach((band,i) => {
        ctx!.save()
        ctx!.rotate(i ? b : a)
        ctx!.globalAlpha = i ? .65 : .9
        ctx!.drawImage(band,-d/2,-d/2)
        ctx!.restore()
      })
      ctx!.restore()
      ctx!.rotate(Math.PI/10)
      if (tone === "amber") {
        ctx!.strokeStyle = "#ffe2a188"
        ctx!.lineWidth = d/130
        ctx!.beginPath()
        ctx!.ellipse(0,0,d*.625,d*.22,0,-.56,Math.PI+.56)
        ctx!.stroke()
      }
      if (!small && !reduced) for (let i=0;i<3;i++) {
        const t = orbit+i*tau/3, x = d*.66*Math.cos(t), y = d*.27*Math.sin(t)
        if (y < 0 && Math.hypot(x,y) < d*.51) continue
        ctx!.fillStyle = "#eaf8ffc9"
        ctx!.beginPath()
        ctx!.arc(x,y,d*(.006-i*.0014),0,tau)
        ctx!.fill()
      }
    }
    function resume() {
      if (base && el.offsetWidth && !document.hidden) paint()
    }
    function resize() {
      const n = Math.round(el.parentElement!.offsetWidth*Math.min(2,Math.max(1,devicePixelRatio)))
      if (n && base?.width !== n) {
        el.width = el.height = Math.round(n*1.5)
        base = material(n,tone)
        bands = [0,1].map(i => ribbon(n,tone,i))
      }
      dpi?.removeEventListener("change",resize)
      dpi = matchMedia("(resolution: "+devicePixelRatio+"dppx)")
      dpi.addEventListener("change",resize)
      resume()
    }
    const observer = new ResizeObserver(resize)
    observer.observe(el)
    document.addEventListener("visibilitychange",resume)
    return () => {
      observer.disconnect()
      dpi?.removeEventListener("change",resize)
      document.removeEventListener("visibilitychange",resume)
    }
  }, [tone,busy,reduced])
  return <div className={"orb "+tone} aria-hidden="true"><canvas ref={ref}/></div>
}

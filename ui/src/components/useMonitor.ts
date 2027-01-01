// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from "react"
import { ipc,preview } from "../lib/ipc"
import type { ProcessItem,TelemetryPoint } from "../types/kleno"
import { mergeSamples } from "./telemetry"

// A late native read still owns the channel when the view is remounted.
let inFlight = false
let earliest = 0
export function useMonitor(covered:boolean) {
  const [paused,pause] = useState(false)
  const [invisible,hide] = useState(document.hidden)
  const hidden=invisible||covered
  const [manual,request] = useState(false)
  const [points,setPoints] = useState<TelemetryPoint[]>([])
  const [processes,setProcesses] = useState<ProcessItem[]>([])
  const [failures,fail] = useState(0)
  const [empty,setEmpty] = useState(false)
  const [busy,setBusy] = useState(false)
  const [old,markOld] = useState(false)
  const timestamp = points.at(-1)?.timestampMs
  const halted = failures>=3
  useEffect(() => {
    function change() { hide(document.hidden); request(false) }
    document.addEventListener("visibilitychange",change)
    return () => document.removeEventListener("visibilitychange",change)
  },[])
  useEffect(() => {
    if (timestamp==null || hidden || paused || halted) return
    markOld(false)
    const timer = setTimeout(() => markOld(true),Math.max(0,3001-(Date.now()-timestamp)))
    return () => clearTimeout(timer)
  },[timestamp,hidden,paused,halted])
  useEffect(() => {
    if (hidden || ((paused || halted) && !manual)) { setBusy(false); return }
    let active = true, timer:number
    async function tick() {
      if (!active || document.hidden) return
      if (inFlight || earliest>performance.now()) {
        timer = window.setTimeout(tick,Math.max(100,earliest-performance.now()))
        return
      }
      inFlight=true
      earliest=performance.now()+1000
      setBusy(true)
      try {
        const data = preview ? (await import("./examples")).monitorExample() : await ipc.getMonitorSnapshot()
        if (!active || document.hidden) return
        setPoints(prev => mergeSamples(prev,data.samples))
        setEmpty(!data.samples.length)
        setProcesses(data.processes)
        fail(0)
      } catch {
        if (active) fail(n => n+1)
      } finally {
        inFlight=false
        if (active) {
          request(false)
          setBusy(false)
          timer=window.setTimeout(tick,Math.max(0,earliest-performance.now()))
        }
      }
    }
    void tick()
    return () => { active=false; clearTimeout(timer) }
  },[paused,hidden,manual,halted])
  return { points,processes,paused,busy:busy||manual,old,empty,failures,halted,
    toggle:() => { request(false); pause(!paused) },
    refresh:() => { if (halted) fail(0); request(true) } }
}

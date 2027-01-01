// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useMemo, useRef, useState } from "react"
import { ipc, preview } from "../lib/ipc"
import { catalog } from "./review"
import { requestGate, retain } from "./request"

const example = () => import("./examples")
const reads = {
  clean: async () => preview ? (await example()).cleanExample() : ipc.scanClean(),
  uninstall: async () => preview ? (await example()).uninstallExample() : ipc.scanUninstall(),
  startup: async () => preview ? (await example()).startupExample() : ipc.scanStartup(),
  disk: async () => preview ? (await example()).diskExample() : ipc.scanDisk(),
}
export type Source = keyof typeof reads
type Event = { time: string, text: string }
type Slot<K extends Source> = {
  data?: Awaited<ReturnType<typeof reads[K]>>
  version?: number
  received?: string
  owner?: string
  start?: number
  status?: "busy" | "failed" | "stopped" | "done"
  pending?: boolean
  removed?: number
  events: Event[]
}
type State = { [K in Source]: Slot<K> }
export type Scan<K extends Source = Source> = Slot<K> & {
  run: () => void
  stop: () => void
  stale: boolean
  count: number
}
const event = (text: string) => ({ time: new Date().toLocaleTimeString(), text })

export function useSnapshots() {
  const gates = useRef({ clean: requestGate(), startup: requestGate(), uninstall: requestGate(), disk: requestGate() })
  const [state, setState] = useState<State>({ clean:{events:[]}, uninstall:{events:[]},
    startup:{events:[]}, disk:{events:[]} })
  const [ids, select] = useState(new Set<string>())
  const rules = useMemo(() => catalog(state.clean.data, state.uninstall.data, state.startup.data,
    (Object.keys(state) as Source[]).filter(k => state[k].status !== "done")), [state])
  const selected = useMemo(() => retain(ids, rules.available), [ids, rules])
  useEffect(() => { if (selected.size !== ids.size) select(selected) }, [ids, selected])
  const items = [...selected].map(id => rules.available.get(id)!)
  function toggle(id: string) {
    if (!rules.available.has(id)) return
    select(prev => {
      const next = retain(prev, rules.available)
      if (!next.delete(id)) next.add(id)
      return next
    })
  }

  function source<K extends Source>(key: K, owner: string = key): Scan<K> {
    const gate = gates.current[key]
    const slot = state[key]
    const count = items.filter(i => i.source === key).length
    function update(change: (s: Slot<K>) => Partial<Slot<K>>) {
      setState(prev => ({ ...prev, [key]: { ...prev[key], ...change(prev[key]) } }))
    }
    async function run() {
      const version = gate.begin()
      if (!version) return
      const start = performance.now()
      const first = key === "startup" ? [event("已请求启动项快照")] : []
      select(prev => new Set([...prev].filter(id => rules.available.get(id)?.source !== key)))
      update(() => ({ start, owner, pending:true, status:"busy", events:first, removed:count }))
      try {
        const data = await reads[key]()
        if (!gate.finish(version)) { update(() => ({ pending:false })); return }
        const result = event("suggestions" in data ? "已收到 " + data.suggestions.length + " 条建议" : "")
        update(() => ({ data: data as Slot<K>["data"], version, status:"done", pending:false,
          received:result.time, events:first.length ? [...first, result] : [] }))
      } catch {
        if (!gate.finish(version)) { update(() => ({ pending:false })); return }
        const failure = event("读取失败")
        update(s => ({ status:"failed", pending:false, events:[...s.events, failure] }))
      }
    }
    function stop() {
      if (slot.status !== "busy") return
      gate.stop()
      const stopped = event("已停止等待，结果将忽略")
      update(s => ({ status:"stopped", events:[...s.events, stopped] }))
    }
    return { ...slot, count, run, stop, stale:!!slot.data && slot.status !== "done" }
  }
  return { source, selection:{ ...rules, toggle, selected, items, clear:() => select(new Set()) } }
}

export type Selection = ReturnType<typeof useSnapshots>["selection"]

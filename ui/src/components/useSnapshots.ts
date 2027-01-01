// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react"
import { ipc, preview } from "../lib/ipc"
import { catalog } from "./review"
import { needsPreview, requestGate, retain, refreshFocus } from "./request"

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
  warning?:number
  invalid?:boolean
  events: Event[]
}
type State = { [K in Source]: Slot<K> }
export type Scan<K extends Source = Source> = Slot<K> & {
  run: (event?:React.MouseEvent<HTMLButtonElement>) => void
  proceed:()=>void
  dismiss:(restore?:boolean)=>void
  stop: () => void
  stale: boolean
  count: number
}
const event = (text: string) => ({ time: new Date().toLocaleTimeString(), text })

export function useSnapshots() {
  const focus=useRef(refreshFocus())
  useLayoutEffect(()=>{ focus.current.commit() })
  const gates = useRef({ clean: requestGate(), startup: requestGate(), uninstall: requestGate(), disk: requestGate() })
  const [state, setState] = useState<State>({ clean:{events:[]}, uninstall:{events:[]},
    startup:{events:[]}, disk:{events:[]} })
  const [elapsed,setElapsed] = useState<number>()
  const [ids, select] = useState(new Set<string>())
  const rules = useMemo(() => catalog(state.clean.data, state.uninstall.data, state.startup.data,
    (Object.keys(state) as Source[]).filter(k => state[k].status !== "done")),
    [state.clean.data,state.clean.status,state.uninstall.data,state.uninstall.status,state.startup.data,state.startup.status])
  const selected = useMemo(() => retain(ids, rules.available), [ids, rules])
  useEffect(() => { if (selected.size !== ids.size) select(selected) }, [ids, selected])
  const items = useMemo(()=>[...selected].map(id => rules.available.get(id)!),[selected,rules])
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
    function dismiss(restore=false) {
      focus.current.dismiss(key,restore)
      update(()=>({warning:undefined}))
    }
    async function startRead(confirmed?:number,trigger?:HTMLButtonElement) {
      if (needsPreview(count,confirmed)) {
        if(trigger) focus.current.record(key,trigger)
        update(()=>({warning:count}))
        return
      }
      focus.current.dismiss(key,false)
      const version = gate.begin()
      if (!version) return
      const start = performance.now()
      const first = key === "startup" ? [event("已请求启动项快照")] : []
      select(prev => new Set([...prev].filter(id => rules.available.get(id)?.source !== key)))
      update(() => ({ start, owner, pending:true, warning:undefined, invalid:false, status:"busy", events:first, removed:count }))
      try {
        const data = await reads[key]()
        if (!gate.finish(version)) { update(() => ({ pending:false })); return }
        setElapsed(Math.round(performance.now()-start))
        const result = event("suggestions" in data ? "已收到 " + data.suggestions.length + " 条建议" : "")
        update(() => ({ data: data as Slot<K>["data"], version, status:"done", pending:false,
          removed:undefined, received:result.time, events:first.length ? [...first, result] : [] }))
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
    return { ...slot, count, run:e=>void startRead(undefined,e?.currentTarget), proceed:()=>void startRead(slot.warning),dismiss, stop, stale:!!slot.data && slot.status !== "done" }
  }
  function invalidate(sources:string[]) {
    const keys=(Object.keys(state) as Source[]).filter(k=>sources.includes(k) || sources.includes("all"))
    if (!keys.length) return
    for (const k of keys) gates.current[k].stop()
    setState(prev=>{
      const next={...prev}
      for (const k of keys) if (prev[k].status)
        Object.assign(next,{[k]:{...prev[k],status:"stopped",invalid:true,warning:undefined}})
      return next
    })
    select(prev=>new Set([...prev].filter(id=>!keys.some(k=>k===rules.available.get(id)?.source))))
  }
  const ref = (item:typeof items[number]) => ({id:item.id,generation:state[item.source].data!.generation})
  return { source, elapsed, invalidate, selection:{ ...rules, ref, toggle, selected, items, clear:() => select(new Set()) } }
}

export type Selection = ReturnType<typeof useSnapshots>["selection"]

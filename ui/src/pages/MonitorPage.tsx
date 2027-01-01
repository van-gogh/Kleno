// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useRef, useState } from "react"
import { Cpu, HardDrive, MemoryStick, Network, type LucideIcon } from "lucide-react"
import { init, use } from "echarts/core"
import { CanvasRenderer } from "echarts/renderers"
import { LineChart } from "echarts/charts"
import { GridComponent, TooltipComponent } from "echarts/components"
import type { ProcessItem, TelemetryPoint } from "../types/kleno"
import { Filter, Name, Path, Table } from "../components/Controls"
import { bytes, matches } from "../components/review"
import { CustomSelect } from "../components/CustomSelect"
import { ipc, preview } from "../lib/ipc"
import { monitorExample } from "../components/examples"

use([CanvasRenderer, LineChart, GridComponent, TooltipComponent])

function Trend({ title, value, color, icon: Icon, points, fields }: {
  title: string, value: string, color: string, icon: LucideIcon, points: TelemetryPoint[],
  fields: [keyof TelemetryPoint, string][]
}) {
  const ref = useRef<HTMLDivElement>(null)
  const chart = useRef<ReturnType<typeof init>>(null)
  useEffect(() => {
    const graph = init(ref.current!)
    chart.current = graph
    const observer = new ResizeObserver(() => graph.resize())
    observer.observe(ref.current!)
    return () => { observer.disconnect(); graph.dispose() }
  }, [])
  useEffect(() => {
    const end = points.at(-1)?.timestampMs ?? Date.now()
    const cpu = fields[0][0] === "cpuPercent"
    chart.current?.setOption({
      animation: false, grid: { top: 6, left: 0, right: 0, bottom: 1 },
      xAxis: { type: "time", show: false, min: end - 120000, max: end },
      yAxis: { type: "value", min: 0, max: cpu ? 100 : fields.length === 1 ? points.at(-1)?.memoryTotalBytes : undefined, show: false },
      tooltip: { trigger: "axis", renderMode: "richText", confine: true,
        valueFormatter: (v: number) => cpu ? v.toFixed(1) + "%" : bytes(v) + (fields.length > 1 ? "/s" : "") },
      series: fields.map(([field, name], index) => ({
        type: "line", name, smooth: .3, showSymbol: points.length === 1,
        color: index ? "#d28735" : color, lineStyle: { width: 1.7 },
        areaStyle: { opacity: .09 }, data: points.map(p => [p.timestampMs, p[field]]),
      })),
    })
  }, [points, fields, color])
  return <section className="trend">
    <div className="row"><Icon color={color} />{title}</div>
    <b>{value}</b><div className="graph" ref={ref} />
  </section>
}

export function MonitorPage({ running, refresh }: { running: boolean, refresh: number }) {
  const [points, setPoints] = useState<TelemetryPoint[]>([])
  const [processes, setProcesses] = useState<ProcessItem[]>([])
  const [query, setQuery] = useState("")
  const [order, setOrder] = useState("CPU")
  const [pid, setPid] = useState<number>()
  const [error, setError] = useState(false)
  useEffect(() => {
    if (!running) return
    let active = true
    let busy = false
    async function tick() {
      if (busy) return
      busy = true
      try {
        const snapshot = await ipc.getMonitorSnapshot()
        if (!active) return
        const { processes, samples } = preview && !snapshot.samples.length && !snapshot.processes.length
          ? monitorExample() : snapshot
        setError(false)
        setProcesses(processes)
        setPoints(prev => {
          const unique = new Map([...prev, ...samples].map(p => [p.timestampMs, p]))
          const sorted = [...unique.values()].sort((a, b) => a.timestampMs - b.timestampMs)
          return sorted.filter(p => p.timestampMs >= sorted.at(-1)!.timestampMs - 120000)
        })
      } catch { if (active) setError(true) }
      finally { busy = false }
    }
    void tick()
    const timer = window.setInterval(tick, 1000)
    return () => { active = false; clearInterval(timer) }
  }, [running, refresh])

  const p = points.at(-1)
  const field = order === "CPU" ? "cpuPercent" : "memoryBytes"
  const rows = processes.filter(a => matches(query, a.name, String(a.pid))).sort((a,b) => b[field] - a[field])
  const current = rows.find(a => a.pid === pid) ?? rows[0]
  return <>
    <div className="row"><h3>最近 120 秒</h3><span className="badge mode" role="status">
      {!running ? "已暂停" : error ? "读取失败，正在重试" : p ? "每秒更新" : "等待采样"}</span>
      <div className="spacer" />{p && new Date(p.timestampMs).toLocaleTimeString()}</div>
    <div className="charts">
      <Trend icon={Cpu} title="CPU" color="#386ab3" fields={[["cpuPercent","CPU"]]} points={points}
        value={p ? p.cpuPercent.toFixed(1) + "%" : "—"} />
      <Trend icon={MemoryStick} title="内存" color="#128574" fields={[["memoryUsedBytes","内存"]]} points={points}
        value={p ? bytes(p.memoryUsedBytes) + " / " + bytes(p.memoryTotalBytes) : "—"} />
      <Trend icon={HardDrive} title="磁盘 · 读 / 写" color="#386ab3" points={points}
        fields={[["diskReadBytesPerSec","读"],["diskWriteBytesPerSec","写"]]}
        value={p ? bytes(p.diskReadBytesPerSec) + "/s · " + bytes(p.diskWriteBytesPerSec) + "/s" : "—"} />
      <Trend icon={Network} title="网络 · 收 / 发" color="#128574" points={points}
        fields={[["networkRxBytesPerSec","收"],["networkTxBytesPerSec","发"]]}
        value={p ? bytes(p.networkRxBytesPerSec) + "/s · " + bytes(p.networkTxBytesPerSec) + "/s" : "—"} />
    </div>
    <section className="list">
      <div className="tools"><h3>进程 ({rows.length})</h3><Filter placeholder="搜索进程或 PID" value={query} change={setQuery} />
        <div className="spacer" /><CustomSelect label="降序" value={order} options={["CPU","内存"]} onChange={setOrder} /></div>
      <Table count={rows.length} headings={["进程名称", "#PID", "#CPU", "#内存", "#磁盘 I/O"]}>
        {rows.map(a => <tr key={a.pid} aria-selected={a === current} onClick={() => setPid(a.pid)}>
          <Name name={a.name} choose={() => setPid(a.pid)} /><td className="num">{a.pid}</td>
          <td className="num">{a.cpuPercent.toFixed(1)}%</td><td className="num">{bytes(a.memoryBytes)}</td>
          <td className="num" title="进程接口未提供磁盘 I/O">—</td>
        </tr>)}
      </Table>
      {current && <div className="detail"><Path key={current.pid} path={current.executablePath ?? ""} /></div>}
    </section>
  </>
}

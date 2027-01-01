// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState, type ReactNode } from "react"
import { ArrowDown, ArrowUp, Cpu, HardDrive, MemoryStick, Pause, Play, RefreshCw, Activity, Layers,
  type LucideIcon } from "lucide-react"
import type { ProcessItem } from "../types/kleno"
import { Empty, Filter, Path } from "../components/Controls"
import { CustomSelect } from "../components/CustomSelect"
import { OpticalOrb } from "../components/OpticalOrb"
import { bytes,matches } from "../components/review"
import { Trend } from "../components/Trend"
import { useMonitor } from "../components/useMonitor"

const rates = [
  ["磁盘读取","diskReadBytesPerSec",HardDrive,"#a0c5fc"],
  ["磁盘写入","diskWriteBytesPerSec",HardDrive,"#e8b779"],
  ["网络接收","networkRxBytesPerSec",ArrowDown,"#79d9b6"],
  ["网络发送","networkTxBytesPerSec",ArrowUp,"#9abfff"],
] as const
function Card({ label,value,icon:Icon,children,color="#efd294" }: {
  label:string,value:string,icon:LucideIcon,children:ReactNode,color?:string
}) {
  const [number,unit]=value.split(" ")
  return <article className="metric">
    <div className="row"><Icon color={color}/>{label}</div>
    <strong>{number} <small>{unit}</small></strong>{children}
  </article>
}
const identity = (p:ProcessItem) => p.pid+"-"+p.name
const percent = (n:number) => Number.isFinite(n)?n.toFixed(1)+"%":"—"
const width = (n:number) => ({width:Math.min(100,Math.max(0,n))+"%"})

export default function MonitorPage() {
  const { points,processes,busy,old,empty,failures,paused,halted,toggle,refresh }=useMonitor()
  const [query,search]=useState("")
  const [sort,order]=useState("CPU 降序")
  const [id,choose]=useState("")
  const picked=processes.find(p => identity(p)===id)
  useEffect(() => { if (!picked) choose("") },[picked])
  const p=points.at(-1)
  const ready=points.length>1 && !empty
  const state=halted?"采样已停止":paused?"已暂停":failures?"读取失败":old?"数据已旧":
    empty?"未返回样本":p?"已收到":"等待采样"
  const pending=p && !paused && !halted && !failures && !empty && !old?"采样中":"—"
  const field=sort==="CPU 降序"?"cpuPercent":"memoryBytes"
  const rows=processes.filter(a => matches(query,a.name,String(a.pid))).sort((a,b) => b[field]-a[field])
  return <section className="monitor">
    <div className="metrics">
      <Card label="采样状态" icon={Activity} value={state}>
        <OpticalOrb tone="gold"/><small>{p?"最近 "+new Date(p.timestampMs).toLocaleTimeString():"等待时间戳"}</small>
      </Card>
      <Card label="总 CPU · 最近 24 点" icon={Cpu} color="#83dbbd" value={ready?percent(p!.cpuPercent):pending}>
        {ready && <Trend points={points} field="cpuPercent" color="#83dbbd"/>}
      </Card>
      <Card label="内存使用" icon={MemoryStick} color="#aacaff" value={bytes(p?.memoryUsedBytes)}>
        {p && p.memoryTotalBytes>0 && <><div className="bar"><i style={width(100*p.memoryUsedBytes/p.memoryTotalBytes)}/></div>
          <small>共 {bytes(p.memoryTotalBytes)}</small></>}
      </Card>
      <Card label="进程样本" icon={Layers} value={!p && !empty && !processes.length?"—":processes.length+" 项"}>
        <small>最多返回 20 项</small>
      </Card>
      {rates.map(([label,key,icon,color]) => <Card key={key} label={label} icon={icon} color={color}
        value={ready && p && Number.isFinite(p[key])?bytes(p[key])+"/s":pending}>
        {ready && <Trend points={points} field={key} color={color}/>}
      </Card>)}
    </div>
    <div className="row process-tools">
      <h3>进程</h3><Filter value={query} change={search} placeholder="搜索进程或 PID"/>
      <span className="push" role="status">{halted?"连续三次失败，请手动重试":failures?"读取失败，正在重试":old && !paused?"数据已旧":""}</span>
      <CustomSelect label="排序" options={["CPU 降序","内存降序"]} value={sort} onChange={order}/>
      {!halted && <button onClick={toggle}>{paused?<Play/>:<Pause/>}{paused?"恢复采样":"暂停采样"}</button>}
      <button aria-label={halted?"重试":"刷新"} disabled={busy} onClick={refresh}><RefreshCw/>{halted && "重试"}</button>
    </div>
    <div className="scroll processes">
      <table><thead><tr><th>名称</th><th>PID</th><th>CPU</th><th>内存</th></tr></thead>
        <tbody>{rows.map(a => <tr key={identity(a)} aria-selected={a===picked} onClick={() => choose(identity(a))}>
          <td><button onClick={() => choose(identity(a))}><span className="ellipsis">{a.name}</span></button></td>
          <td>{a.pid}</td><td><div className="usage"><div className="bar"><i style={width(a.cpuPercent)}/></div>
            {percent(a.cpuPercent)}</div></td><td>{bytes(a.memoryBytes)}</td>
        </tr>)}</tbody>
      </table>
      {!rows.length && (processes.length?<Empty reset={() => search("")}/>:
        <Empty>{busy && !p && !empty?"等待采样":"未返回进程样本"}</Empty>)}
    </div>
    <div className="process-path">{picked?<Path key={id} path={picked.executablePath??""}/>:
      <small>选择进程查看路径 · 仅显示采样报告值</small>}</div>
  </section>
}

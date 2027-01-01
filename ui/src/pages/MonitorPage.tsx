// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState, Fragment, type ReactNode } from "react"
import { ArrowDown, ArrowUp, Cpu, HardDrive, MemoryStick, Pause, Play, RefreshCw, Activity, Layers,
  type LucideIcon } from "lucide-react"
import type { ProcessItem } from "../types/kleno"
import { Capacity, Empty, Filter, Path } from "../components/Controls"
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
const identity = (p:ProcessItem) => JSON.stringify([p.pid,p.name,p.executablePath])
const percent = (n:number) => Number.isFinite(n)?n.toFixed(1)+"%":"—"
const width = (n:number) => ({width:Math.min(100,Math.max(0,n))+"%"})

export default function MonitorPage({covered,sample}:{covered:boolean,sample:(ms:number)=>void}) {
  const { points,processes,busy,old,empty,failures,paused,halted,toggle,refresh }=useMonitor(covered)
  const [query,search]=useState("")
  const [sort,order]=useState("CPU 降序")
  const [id,choose]=useState("")
  const [unverified,remember]=useState<ProcessItem>()
  const picked=processes.find(p => identity(p)===id && (p.executablePath || unverified===p))
  useEffect(() => { if (!picked) choose("") },[picked])
  const p=points.at(-1)
  useEffect(()=>{if(p)sample(p.timestampMs)},[p,sample])
  const ready=points.length>1 && !empty
  const state=halted?"采样已停止":paused?"已暂停":failures?"读取失败":old?"数据已旧":
    empty?"未返回样本":p?"已收到":"等待采样"
  const pending=p && !paused && !halted && !failures && !empty && !old?"采样中":"—"
  const field=sort==="CPU 降序"?"cpuPercent":"memoryBytes"
  const sorted=processes.filter(a => matches(query,a.name,String(a.pid))).sort((a,b) => b[field]-a[field])
  const [pointer,hold]=useState<ProcessItem[]>()
  const [keyboard,focus]=useState<ProcessItem[]>()
  const frozen=keyboard??pointer
  useEffect(()=>{
    if(!pointer)return
    const release=()=>hold(undefined)
    window.addEventListener("pointerup",release)
    window.addEventListener("pointercancel",release)
    window.addEventListener("blur",release)
    return ()=>{
      window.removeEventListener("pointerup",release)
      window.removeEventListener("pointercancel",release)
      window.removeEventListener("blur",release)
    }
  },[pointer])
  const rows=frozen??sorted
  return <section className="monitor-page" aria-label="系统状态与进程" tabIndex={0}>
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
      {frozen && <button onPointerDown={e=>e.preventDefault()} onClick={()=>{focus(undefined);hold(undefined)}}>恢复排序</button>}
      <CustomSelect label="排序" options={["CPU 降序","内存降序"]} value={sort} onChange={order}/>
      {!halted && <button onClick={toggle}>{paused?<Play/>:<Pause/>}{paused?"恢复采样":"暂停采样"}</button>}
      <button aria-label={halted?"重试":"刷新"} disabled={busy} onClick={refresh}><RefreshCw/>{halted && "重试"}</button>
    </div>
    <div className="processes" onPointerDown={e=>{if(e.button===0)hold(rows)}}
      onFocus={e=>{if(e.target.matches(":focus-visible"))focus(rows)}}
      onBlur={e=>{if(!e.currentTarget.contains(e.relatedTarget))focus(undefined)}}>
      <table><thead><tr><th>名称</th><th>PID</th><th>CPU</th><th>内存</th></tr></thead>
        <tbody>{rows.map(row=>{
          const key=identity(row)
          const a=frozen?processes.find(p=>p===row || p.executablePath && identity(p)===key):row
          const open=!!a && a===picked
          return <Fragment key={key}>
            <tr aria-selected={open} onClick={()=>{if(a){choose(open?"":key);remember(a.executablePath?undefined:a)}}}>
              <td><button aria-expanded={open} aria-disabled={!a}><span className="ellipsis">{row.name}</span></button></td>
              <td>{row.pid}</td>
              {a?<><td><div className="usage"><div className="bar"><i style={width(a.cpuPercent)}/></div>
                {percent(a.cpuPercent)}</div></td><td><Capacity value={a.memoryBytes}/></td></>:
                <td colSpan={2}>本次未返回</td>}
            </tr>
            {open && <tr><td colSpan={4} className="process-path"><Path path={a.executablePath??""}/></td></tr>}
          </Fragment>
        })}</tbody>
      </table>
      {!rows.length && (processes.length?<Empty reset={() => search("")}/>:
        <Empty>{busy && !p && !empty?"等待采样":"未返回进程样本"}</Empty>)}
    </div>

  </section>
}

// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from "react"
import { ipc } from "../lib/ipc"
import type { AuditPage, AuditQuery, BackupListView } from "../types/kleno"
import { CopyButton } from "../components/Controls"
import { CustomSelect } from "../components/CustomSelect"
import { actions,can,diagnostic,errorHint,localTime,modes,outcomes } from "../components/policy"
import { useSession } from "../components/Session"
import { bytes } from "../components/review"

export function License({elapsed,sample}:{elapsed?:number,sample?:number}){
  const {info}=useSession()
  const [license,show]=useState("")
  const [text,load]=useState("")
  useEffect(()=>{
    let live=true
    if(license)void(license==="GPL-3.0-or-later"?ipc.getLicense():ipc.getNotices())
      .then(t=>{if(live)load(t)},e=>{if(live)load(errorHint(e))})
    return ()=>{live=false}
  },[license])
  return <>
    <div className="settings-card">
      <div className="setting"><b>Kleno　{info?.version??"版本未知"}</b>
        <CopyButton value={diagnostic(info,elapsed,sample)} label="复制诊断摘要" showLabel/></div>
      <div className="row">{["GPL-3.0-or-later","第三方开源许可"].map(l=>
        <button key={l} aria-pressed={license===l} onClick={()=>{load("");show(license===l?"":l)}}>{l}</button>)}</div>
    </div>
    {license&&<pre aria-label={license}>{text||"正在读取…"}</pre>}
  </>
}

function RecordTime({ms}:{ms:number}){
  const {text,utc}=localTime(ms)
  return <time title={utc} dateTime={utc}>{text}</time>
}

export function BackupAudit({disabled}:{disabled:boolean}){
  const {info,plan,receipts}=useSession()
  const [list,set]=useState<BackupListView>()
  const [error,fail]=useState("")
  useEffect(()=>{
    let live=true
    set(undefined)
    void ipc.listBackups().then(l=>{if(live)set(l)},e=>{if(live)fail(errorHint(e))})
    return ()=>{live=false}
  },[receipts])
  return <>
    <div className="settings-card"><h3>注册表与启动项备份</h3>
      {error&&<p role="alert">{error}</p>}
      {list && !list.backups.length && <p>暂无备份</p>}
      {list?.backups.map(b=><div className="setting" key={b.id}><div>{b.label}
        <p><RecordTime ms={b.createdAtMs}/>　{b.blockedReason}</p></div>
        <button className="soft" disabled={disabled||!b.canRollback||
          !can(info,({run:"startupRunToggle",link:"startupLinkToggle",task:"startupTaskToggle"} as const)[b.kind])}
          onClick={()=>plan({kind:"rollback",item:{id:b.id,generation:list.generation}})}>核对回滚</button></div>)}
    </div>
    <Audit key={receipts.length}/>
  </>
}

function Audit(){
  const [query,filter]=useState<AuditQuery>({})
  const [history,turn]=useState<string[]>([])
  const [page,set]=useState<AuditPage>()
  const [error,fail]=useState("")
  useEffect(()=>{
    let live=true
    set(undefined)
    fail("")
    void ipc.listAudit({...query,cursor:history.at(-1),limit:20})
      .then(p=>{if(live)set(p)},e=>{if(live)fail(errorHint(e))})
    return ()=>{live=false}
  },[query,history])
  function selectFilter(field:"action"|"outcome",labels:Record<string,string>,title:string){
    const value=query[field]
    return <CustomSelect label={title} options={[title,...Object.values(labels)]} value={value?labels[value]:title}
      onChange={s=>{turn([]);filter({...query,[field]:Object.keys(labels).find(k=>labels[k]===s)})}}/>
  }
  return <div className="settings-card">
    <div className="row"><h3>脱敏审计</h3><span className="push"/>
      {selectFilter("action",actions,"全部动作")}{selectFilter("outcome",outcomes,"全部结果")}</div>
    {error && <p role="alert">{error}</p>}
    {page && !page.entries.length && <p>暂无记录</p>}
    {page?.entries.map((e,i)=><div className="entry" key={i}>
      <b>{actions[e.action]} · {outcomes[e.outcome]} {e.count} 项</b>　{bytes(e.bytes)}　{e.reasonCode}
      <p><RecordTime ms={e.timestampMs}/>　{modes[e.mode]}　{e.batchId}</p>
    </div>)}
    <div className="row"><button disabled={!history.length} onClick={()=>turn(history.slice(0,-1))}>上一页</button>
      {history.length+1}<button disabled={!page?.nextCursor} onClick={()=>turn([...history,page!.nextCursor!])}>下一页</button></div>
  </div>
}

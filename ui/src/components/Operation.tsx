// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useLayoutEffect, useRef, useState } from "react"
import { ipc } from "../lib/ipc"
import type { AppErrorDto, ExecutionReport, PlanReview } from "../types/kleno"
import { Impact, Risk } from "./Controls"
import { bytes } from "./review"
import { actions, can, errorHint, outcomes, receiptHeading, reconcile } from "./policy"
import { Panel } from "./Panel"
import { useSession, type Intent, type Receipt } from "./Session"

const families={regular:"普通批次",highRisk:"单项高风险",uninstall:"交互卸载",restore:"恢复",purge:"永久清除",rollback:"条件回滚"}
async function build(target:Exclude<Intent,{kind:"receipt"}>) {
  if ("items" in target) return ipc.buildPlan(target.items)
  if (target.kind==="purge") return ipc.planPurge(target.item)
  if (target.kind==="restore") return ipc.planRestore(target.item)
  // Startup scans and the backup inventory have distinct generations.
  const list=await ipc.listBackups()
  const backup=list.backups.find(b=>b.id===target.item.id)
  if(!backup?.canRollback) throw {actionHint:backup?.blockedReason||"备份已变化，请刷新后重试"}
  return ipc.planRollback({generation:list.generation,id:backup.id})
}
function verb(plan:PlanReview,action:keyof typeof actions){
  return plan.family==="rollback"?"恢复启动项":actions[action]
}
function ReceiptView({plan,report}:Receipt) {
  const {items,missing}=reconcile(plan,report)
  const labels=new Map(plan.items.map(i=>[i.id,i.label]))
  const complete=report.phase==="completed" && !missing && items.length===report.total &&
    new Set(items.map(i=>i.id)).size===items.length && items.every(i=>labels.has(i.id)) &&
    items.every(i=>i.outcome==="succeeded" && Number.isSafeInteger(i.reclaimedBytes))
  return <>
    <h3>{families[plan.family]} · {report.total} 项</h3>
    <div className="row receipt-counts">{Object.entries(outcomes).map(([key,label])=>{
      const count=items.filter(i=>i.outcome===key).length+(key==="unverified"?missing:0)
      return count>0 && <span key={key}>{label} {count}</span>
    })}</div>
    <p>实际释放　{complete?bytes(items.reduce((s,i)=>s+i.reclaimedBytes,0)):"未核实"}</p>
    <div className="scroll" tabIndex={0}>
      {[false,true].map(success=>{
        const rows=items.filter(i=>(i.outcome==="succeeded")===success)
        return !!rows.length && <details key={String(success)} open={!success}>
          <summary>{receiptHeading(success,rows.length)}</summary>
            {!success && <small>请重新扫描或查看审计</small>}
          {rows.map((r,i)=><div key={i} className="entry"><b>{labels.get(r.id)||"未匹配对象"}</b>
            <p>{outcomes[r.outcome]}　{r.message}</p></div>)}
        </details>
      })}
    </div>
  </>
}

export function Operation({target,save,onClose,recovery}:{
  target:Intent,save:(r:Receipt)=>void,onClose:()=>void,recovery:()=>void
}) {
  const {info,invalidate}=useSession()
  const prior=target.kind==="receipt"?target.receipt:undefined
  const [plan,set]=useState(prior?.plan)
  const [report,receive]=useState(prior?.report)
  const [error,fail]=useState("")
  const [phase,change]=useState<"building"|"review"|"ack"|"running"|"uncertain"|"finished"|"error">(prior?"finished":"building")
  const [purge,confirm]=useState(false)
  const [stopping,stop]=useState(false)
  const [expired,expire]=useState(false)
  const settled=useRef(false)
  const back=useRef<HTMLButtonElement>(null)
  const pending=useRef(false)
  const closing=useRef(false)
  function rejected(err:unknown){
    fail(errorHint(err))
    invalidate((err as AppErrorDto)?.invalidatedSources??[])
  }
  useEffect(()=>{
    if(target.kind==="receipt")return
    let live=true
    void build(target).then(p=>{
      if(!live || closing.current){void ipc.cancelPlan(p).catch(()=>{});return}
      set(p)
      change("review")
    },e=>{if(live){rejected(e);change("error")}})
    return ()=>{live=false}
  },[target])
  useEffect(()=>{
    if(!plan || phase!=="review")return
    const timer=setTimeout(()=>expire(true),Math.max(0,plan.expiresAtMs-Date.now()))
    return ()=>clearTimeout(timer)
  },[plan,phase])
  useLayoutEffect(()=>{back.current?.focus({preventScroll:true})},[phase,purge])
  const rows=plan?.items.filter(i=>!i.blockedReason)??[]
  const required=rows.filter(i=>i.requiresAck||i.risk==="high")
  const summary=plan?[...new Set(rows.map(i=>i.action))].map(action=>
    verb(plan,action)+" "+rows.filter(i=>i.action===action).length+" 项").join(" · "):""
  const valid=plan && target.kind===plan.family && rows.length>0 &&
    rows.every(i=>can(info,i.action)&&i.risk!=="protected") &&
    (!required.length || plan.family!=="regular") &&
    (!["highRisk","uninstall"].includes(plan.family) || rows.length===1 && required.length===1)
  function accept(p:PlanReview,r:ExecutionReport){
    if(settled.current)return
    if(r.generation!==p.generation || r.planVersion!==p.planVersion)throw {actionHint:"回执不匹配，请查看审计"}
    if(r.phase==="running" || r.phase==="awaitingAck" || r.phase==="draft"){
      change("uncertain")
      return
    }
    settled.current=true
    change("finished")
    receive(r)
    fail("")
    save({plan:p,report:r})
  }
  async function execute(p:PlanReview){
    if(pending.current||!valid||expired||phase!=="review"||closing.current)return
    if(p.expiresAtMs<=Date.now()){expire(true);return}
    if(p.family==="purge"&&!purge){confirm(true);return}
    pending.current=true
    let sent=false
    try{
      const acks=[]
      if(required.length){
        change("ack")
        for(const {id} of required){
          const ack=await ipc.ackHighRisk({...p,id})
          if(ack.id!==id||!ack.token||ack.expiresAtMs<=Date.now())throw {actionHint:"确认已失效，请返回重新核对"}
          acks.push({id,token:ack.token})
        }
      }
      change("running")
      sent=true
      accept(p,await ipc.executePlan({...p,acks}))
    } catch(e){
      if(!settled.current){rejected(e);change(sent?"uncertain":"error")}
    } finally {pending.current=false}
  }
  async function check(p:PlanReview,cancel:boolean){
    if(stopping)return
    stop(true)
    try{accept(p,await (cancel?ipc.cancelPlan(p):ipc.getExecution(p)))}
    catch(e){if(!settled.current)rejected(e)}
    finally{stop(false)}
  }
  function allowClose(){
    if(phase==="running" || phase==="ack" || stopping)return false
    if(plan && !closing.current && (phase==="review" || phase==="error"))
      void ipc.cancelPlan(plan).catch(rejected)
    closing.current=true
    return true
  }
  return <Panel title={report?"执行回执":plan?families[plan.family]+"核对":"核对操作"} onClose={onClose} allowClose={allowClose}>
    {close=><>
      {error && <p role="alert">{error}</p>}
      {report && plan?<ReceiptView plan={plan} report={report}/>:plan?<><h3>{summary||"没有可执行项"}</h3>
        {rows.some(i=>i.action==="quarantineIsolate") && <Impact totals={plan.totals}/>}
        <div className="scroll" tabIndex={0}>
          {plan.warnings.map((w,i)=><p className="medium" key={i}>{w}</p>)}
          {[...plan.items].sort((a,b)=>Number(!!b.blockedReason)-Number(!!a.blockedReason)).map((r,i)=>
            <article className="entry" key={i}>
              <b>{r.label}</b><p><Risk risk={r.risk}/>　{r.blockedReason?"已排除 · "+r.blockedReason:verb(plan,r.action)}
                {!r.reversible && !r.blockedReason && " · 不可撤销"}</p>
            </article>)}
        </div>
        {phase==="review" && (expired?<p role="alert">核对已过期，请返回重建</p>:!valid?
          <p role="alert">没有获准的操作，或需拆分后重新核对。</p>:purge?
          <p role="alert">再次确认永久清除这 {rows.length} 项？清除后无法恢复。</p>:
          required.length>0 && <p>下一步需通过系统原生确认</p>)}
        {phase==="ack" && <p role="status">等待原生确认…</p>}
        {phase==="running" && <p role="status">正在执行，取消仅在安全点生效。</p>}
        {phase==="uncertain" && <p role="alert">结果待核实，请查询进度或查看审计，勿重复执行。</p>}
      </>:phase==="building"&&<p>正在核对…</p>}
      <div className="panel-foot row">
        <button ref={back} data-return onClick={close} disabled={phase==="ack"||phase==="running"}>返回</button>
        {plan && phase==="review" && <button className="primary push" disabled={!valid||expired}
          onClick={e=>{if(e.detail<2)void execute(plan)}}>{purge?"确认不可恢复 · ":required.length?"单项确认 · ":""}{summary||"执行"}</button>}
        {plan && (phase==="running"||phase==="uncertain") && <>
          <button disabled={stopping} onClick={()=>check(plan,true)}>请求取消</button>
          {phase==="uncertain" && <button disabled={stopping} onClick={()=>check(plan,false)}>查询进度</button>}</>}
        {report?.batchId && plan?.items.some(i=>i.action==="quarantineIsolate") &&
          <button className="soft push" onClick={recovery}>查看恢复</button>}
      </div>
    </>}
  </Panel>
}

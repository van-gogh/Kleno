// SPDX-License-Identifier: GPL-3.0-or-later
import { useLayoutEffect, useRef, useState } from "react"
import { Archive, Folders, Info, Settings, ShieldCheck, X } from "lucide-react"
import { ipc,preview } from "../lib/ipc"
import type { AppErrorDto, PickedLocationView, SettingsPatch, SettingsView, UninstallScanSnapshot } from "../types/kleno"
import { Panel } from "../components/Panel"
import { CustomSelect } from "../components/CustomSelect"
import { useSession } from "../components/Session"
import { can,errorHint,modeName,validSettings } from "../components/policy"
import { ModeBadge } from "../components/TopBar"
import { BackupAudit, License } from "./SettingsRecords"

const groups=[["常规与外观",Settings],["清理与保护名单",ShieldCheck],["隔离仓",Archive],["备份与审计",Folders],["关于与许可",Info]] as const
export const tabs={clean:"清理",software:"软件",optimize:"优化",disk:"分析",monitor:"状态"} as const
function Choice<T extends string>({label,options,value,change,disabled}:{
  disabled:boolean,label:string,options:Record<T,string>,value:T,change:(v:T)=>void
}){
  const keys=Object.keys(options) as T[]
  return <div className="setting choice-row"><span>{label}</span>
    <CustomSelect disabled={disabled} label={label} value={options[value]} options={keys.map(k=>options[k])}
      onChange={s=>change(keys.find(k=>options[k]===s)!)}/></div>
}
type Field="tempAgeDays"|"limitMib"|"remindAtPercent"|"retentionDays"
type Pick="addPaths"|"addVaultRoots"|"backupRoot"
type Pending=Record<Pick,PickedLocationView[]>
export function SettingsPage({apps,apply,onClose,elapsed,sample}:{
  apps?:UninstallScanSnapshot,apply:(s:SettingsView)=>Promise<void>,onClose:(vault:boolean)=>void,elapsed?:number,sample?:number
}) {
  const {settings:s,info,invalidate}=useSession()
  const [group,navigate]=useState(0)
  const [patch,edit]=useState<SettingsPatch>({})
  const [picked,set]=useState<Pending>({addPaths:[],addVaultRoots:[],backupRoot:[]})
  const [busy,wait]=useState(false)
  const [error,fail]=useState("")
  const [notice,notify]=useState("")
  const [question,ask]=useState<"reset"|"cancel"|"vault">()
  const right=useRef<HTMLDivElement>(null)
  const vault=useRef(false)
  const dirty=Object.keys(patch).length>0
  const writable=!!s && s.corruption==="healthy" && can(info,"settingsSave") && !preview
  const general=s?.general
  const valid=s&&validSettings({...s, ...patch, scan:{tempAgeDays:patch.tempAgeDays??s.scan.tempAgeDays}})
  useLayoutEffect(()=>{if(right.current)right.current.scrollTop=0},[group])
  function update(p:SettingsPatch){
    edit(prev=>({...prev,...p}))
    ask(undefined)
    fail("")
    notify("")
  }
  async function request(job:()=>Promise<void>){
    if(busy)return
    wait(true)
    fail("")
    ask(undefined)
    try{await job()}
    catch(e){invalidate((e as AppErrorDto)?.invalidatedSources??[]);fail(errorHint(e))}
    finally{wait(false)}
  }
  async function commit(action:"save"|"reset"|"exit"){
    if(!s || (action!=="exit"&&!writable))return
    const saved=await (action==="exit"?ipc.requestExitReadOnlyNextLaunch(s.revision):
      action==="reset"?ipc.resetSettings(s.revision):ipc.saveSettings(s.revision,patch))
    await apply(saved)
    edit({})
    set({addPaths:[],addVaultRoots:[],backupRoot:[]})
    notify(action==="exit"?"已申请下次启动退出安全只读，本次仍为只读":action==="reset"?"已恢复默认":"已保存")
  }
  function pick(key:Pick){
    return request(async()=>{
      const item=await ({addPaths:ipc.pickProtectedPath,addVaultRoots:ipc.pickVaultRoot,backupRoot:ipc.pickBackupRoot}[key])()
      if(!item)return
      if(picked[key].some(p=>p.id===item.id))return
      const next=key==="backupRoot"?[item]:[...picked[key],item]
      set({...picked,[key]:next})
      update(key==="backupRoot"?{backupRoot:item.id}:{[key]:next.map(i=>i.id)})
    })
  }
  function number(field:Field,label:string,min:number,max:number,unit:string){
    const v=patch[field]??(field==="tempAgeDays"?s!.scan.tempAgeDays:s![field])
    return <label className="setting"><span>{label}</span><span className="row">
      <input type="number" disabled={!writable||busy} required min={min} max={max} value={Number.isNaN(v)?"":v}
        title={min+" – "+max} onChange={e=>update({[field]:e.target.valueAsNumber})}/><span className="unit">{unit}</span></span></label>
  }
  function records(kind:"Paths"|"Apps"|"VaultRoots"){
    const removing=patch[`remove${kind}`]??[]
    const originals=kind==="Paths"?s!.protectedPaths:kind==="Apps"?s!.protectedApps:s!.vaults
    const key=`add${kind}` as const
    const added=key==="addApps"?(patch.addApps??[]).map(i=>({...i,label:apps?.apps.find(a=>a.id===i.id)?.name??"快照已失效"})):picked[key]
    return <>
      {originals.map(i=><div className="setting" key={i.id}><div>
        <span>{i.label}</span> <small>{"scope" in i?i.scope:i.volumeLabel}</small>
        {"invalidReason" in i && <p className="medium">{i.invalidReason}</p>}</div>
        <button disabled={!writable||busy} onClick={()=>update({[`remove${kind}`]:removing.includes(i.id)?removing.filter(id=>id!==i.id):[...removing,i.id]})}>
          {removing.includes(i.id)?"撤销移除":kind==="VaultRoots"?"停用仓位":"移除"}</button></div>)}
      {added.map(i=><div className="setting" key={i.id}>{i.label}
        <button disabled={!writable||busy} aria-label="取消添加" onClick={()=>{
          if(key==="addApps")update({addApps:patch.addApps?.filter(a=>a.id!==i.id)})
          else {
            const next=picked[key].filter(a=>a.id!==i.id)
            set({...picked,[key]:next})
            update({[key]:next.map(a=>a.id)})
          }
        }}><X/></button></div>)}
    </>
  }
  const available=apps?.apps.filter(a=>!patch.addApps?.some(i=>i.id===a.id))??[]
  const editable={"aria-disabled":!writable||busy}
  function leave(){
    if(busy)return false
    if(question){ask(undefined);return false}
    if(dirty){ask("cancel");return false}
    return true
  }
  return <Panel kind="settings" title="设置" onClose={()=>onClose(vault.current)} allowClose={leave}>
    {close=><>
      <div className="settings-body">
        <nav>{groups.map(([name,Icon],i)=><button key={name} aria-pressed={group===i}
          onClick={()=>navigate(i)}><Icon/>{name}</button>)}</nav>
        <div className="scroll settings-content" ref={right} tabIndex={0}>
          <div className="row"><h3>{groups[group][0]}</h3><div className="push"><ModeBadge/></div></div>
          {!s && <p role="alert">设置未能载入，已锁定修改。</p>}
          {group===0 && general && <>
            <div className="settings-card" {...editable}>
              <Choice disabled={!writable||busy} label="默认启动页" options={tabs} value={patch.startTab??general.startTab} change={startTab=>update({startTab})}/>
              <Choice disabled={!writable||busy} label="界面密度" options={{comfortable:"舒适",compact:"紧凑"}} value={patch.density??general.density} change={density=>update({density})}/>
              <Choice disabled={!writable||busy} label="动态效果" options={{system:"跟随系统",reduce:"强制减弱"}} value={patch.motion??general.motion} change={motion=>update({motion})}/>
              <Choice disabled={!writable||busy} label="关闭窗口" options={{exit:"退出",minimize:"最小化到任务栏"}} value={patch.closeBehavior??general.closeBehavior}
                change={closeBehavior=>update({closeBehavior})}/>
            </div>
            <div className="settings-card">
              <label className="setting">安全只读模式
                <span className="row">{writable?"保存后立即生效并清空勾选":modeName(info)}
                <input type="checkbox" disabled={!writable||busy} checked={info?.readOnly|| (patch.readOnly??general.readOnly)}
                  onChange={e=>update({readOnly:e.target.checked})}/></span></label>
              {info?.mode==="readOnlyPreference" && s?.corruption==="healthy" &&
                <button className="soft" disabled={busy||!general.readOnly} onClick={()=>request(()=>commit("exit"))}>下次启动退出安全只读</button>}
            </div>
          </>}
          {group===1 && s && <div {...editable}>
            <div className="settings-card">{number("tempAgeDays","临时文件过期阈值",1,365,"天")}</div>
            <div className="settings-card">
              <div className="setting">保护路径<button disabled={!writable||busy} className="soft" onClick={()=>pick("addPaths")}>添加路径</button></div>
              {records("Paths")}
            </div>
            <div className="settings-card">
              <div className="setting">保护应用
                {available.length?<CustomSelect disabled={!writable||busy} label="添加应用" value="添加应用"
                  options={available.map((a,i)=>(i+1)+" · "+a.name+" "+(a.version??""))}
                  onChange={label=>update({addApps:[...patch.addApps??[],{generation:apps!.generation,id:available[parseInt(label)-1].id}]})}/>:
                  <small>{apps?"没有更多应用":"请先在软件页读取应用"}</small>}</div>
              {records("Apps")}
            </div>
          </div>}
          {group===2 && s && <>
            <div {...editable}>
              <div className="settings-card"><div className="setting">分卷仓路径
                <button disabled={!writable||busy} className="soft" onClick={()=>pick("addVaultRoots")}>选择新仓位</button></div>
                {!s.vaults.length && !picked.addVaultRoots.length && <p>按源盘自动分卷（默认）</p>}
                <small>默认使用 %LOCALAPPDATA%\Kleno\Quarantine。自定义仓位需选择同卷、仅本人可访问的 NTFS 文件夹。</small>
                {records("VaultRoots")}</div>
              <div className="settings-card">
                {number("limitMib","总配额",256,1048576,"MiB")}
                <label className="setting">启用提醒<input disabled={!writable||busy} type="checkbox" checked={patch.reminders??s.reminders}
                  onChange={e=>update({reminders:e.target.checked})}/></label>
                {number("remindAtPercent","配额提醒阈值",50,95,"%")}
                {number("retentionDays","保留提醒天数",1,365,"天")}
              </div>
            </div>
            <button className="soft" disabled={busy} onClick={()=>{if(dirty)ask("vault");else{vault.current=true;close()}}}>打开恢复仓</button>
          </>}
          {group===3 && <>
            {s && <div className="settings-card"><div className="setting">备份目录
              <button className="soft" disabled={!writable||busy} onClick={()=>pick("backupRoot")}>更换目录</button></div>
              <code>{picked.backupRoot[0]?.label??s.backupRoot.label}</code></div>}
            <BackupAudit disabled={dirty||busy}/>
          </>}
          {group===4 && <License elapsed={elapsed} sample={sample}/>}
        </div>
      </div>
      <div className="panel-foot row">
        {question?<><span className="medium">{question==="reset"?"恢复默认可能移除自定义保护，并将放弃未保存的更改。继续？":"放弃未保存的更改？"}</span>
          <button className="soft push" onClick={()=>ask(undefined)}>返回</button>
          <button onClick={()=>{if(question==="reset")void request(()=>commit("reset"))
            else onClose(question==="vault")}}>确认{question==="reset"?"恢复默认":"放弃"}</button></>:
          <><button disabled={busy||!writable} onClick={()=>ask("reset")}>恢复默认</button>
            {error||s&&!valid?<span role="alert">{error||"请检查数值范围"}</span>:
              <span role="status">{notice||(!writable?(info?.blockedReasons.join(" · ")||"设置修改未开放"):"")}</span>}
            <button className="push" onClick={close}>取消</button>
            <button className="primary" disabled={busy||!writable||!dirty||!valid} onClick={()=>request(()=>commit("save"))}>保存</button></>}
      </div>
    </>}
  </Panel>
}

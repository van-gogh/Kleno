// SPDX-License-Identifier: GPL-3.0-or-later
import type { ActionKind, AppInfo, ExecutionReport, PlanReview, SettingsView, WriteMode } from "../types/kleno"
import type { Review } from "./review"

export const modes:Record<WriteMode,string> = {
  readOnlyBuild:"只读构建", readOnlyCli:"命令行只读", readOnlyCorrupt:"损坏只读", readOnlyDev:"开发只读",
  readOnlyPreference:"偏好只读", fullWriteUser:"普通可写",
}
export const actions:Record<ActionKind,string> = {
  quarantineIsolate:"隔离", quarantineRestore:"恢复", quarantinePurge:"永久清除",
  startupRunToggle:"备份并停用 Run 项", startupLinkToggle:"备份并停用快捷方式", startupTaskToggle:"备份并停用任务",
  uninstallInteractive:"启动交互卸载", revealInExplorer:"在资源管理器中显示", settingsSave:"保存设置",
}
export const outcomes = {succeeded:"成功", skipped:"跳过", failed:"失败", blocked:"阻止", cancelled:"取消", unverified:"待核实"}
export const can = (info:AppInfo|undefined, action:ActionKind) =>
  info?.mode==="fullWriteUser" && !info.readOnly && !!info.allowedActions?.includes(action)
export const modeName = (info?:AppInfo) => info && modes[info.mode] || "模式未确认"
export function menuIndex(key:string,i:number,n:number) {
  if (key==="End") return n-1
  if (key==="Home") return 0
  if (key==="ArrowUp" || key==="ArrowDown") return (i+n+(key==="ArrowDown"?1:-1))%n
}
export function diagnostic(info?:AppInfo, elapsed?:number, sample?:number) {
  return [info?.version && /^\d+(\.\d+){1,3}(-[\w.-]+)?$/.test(info.version) && "版本 "+info.version,
    "模式 "+modeName(info), Number.isFinite(elapsed) && "最近扫描 "+elapsed+" ms",
    sample && Number.isFinite(sample) && "采样时刻 "+new Date(sample).toLocaleString()].filter(Boolean).join("\n")
}
export function validSettings(s:Pick<SettingsView,"scan"|"limitMib"|"remindAtPercent"|"retentionDays">) {
  const integer=(v:number,min:number,max:number)=>Number.isInteger(v)&&v>=min&&v<=max
  return integer(s.scan.tempAgeDays,1,365) && integer(s.limitMib,256,1048576) &&
    integer(s.remindAtPercent,50,95) && integer(s.retentionDays,1,365)
}
export function impact(rows:Review[]) {
  const targets = new Map(rows.filter(i=>i.action==="quarantineIsolate" && !i.reason && !i.admin).map(i=>[i.id,i]))
  if (!targets.size) return
  const sum = [...targets.values()].reduce((s,i)=>s+(i.reclaimableBytes??NaN),0)
  return { reclaimableBytes:sum, immediateReleaseBytes:0 }
}
export function outside(rows:Review[],visible:Set<string>) {
  return new Set(rows.filter(i=>i.source==="clean"&&!visible.has(i.id)).map(i=>i.id))
}
export function reconcile(plan:PlanReview,report:ExecutionReport) {
  const expected = plan.items.filter(i=>!i.blockedReason)
  const items = [...report.items]
  const seen = new Set(items.map(r=>r.id))
  for (const item of expected) if (!seen.has(item.id))
    items.push({id:item.id,outcome:"unverified",message:"未返回分项结果",reclaimedBytes:0})
  return {items,missing:Math.max(0,report.total-items.length)}
}
export const errorHint = (err:unknown) => (err as {actionHint?:string})?.actionHint || "无法完成请求，请重新读取后核对。"

export function localTime(ms:number) {
  const d=new Date(ms)
  if(!Number.isFinite(d.getTime()))return {text:"时间未知",utc:undefined}
  const pad=(n:number)=>String(n).padStart(2,"0")
  const offset=-d.getTimezoneOffset(),minutes=Math.abs(offset)
  const zone="UTC"+(offset<0?"-":"+")+Math.floor(minutes/60)+(minutes%60?":"+pad(minutes%60):"")
  const date=[d.getFullYear(),pad(d.getMonth()+1),pad(d.getDate())].join("-")
  const clock=[d.getHours(),d.getMinutes(),d.getSeconds()].map(pad).join(":")
  return {text:date+" "+clock+" "+zone,utc:d.toISOString()}
}

export const receiptHeading=(success:boolean,count:number)=>
  (success?"成功":"例外")+" "+count+" 项"

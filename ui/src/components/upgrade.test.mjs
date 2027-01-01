// SPDX-License-Identifier: GPL-3.0-or-later
import test from "node:test"
import assert from "node:assert/strict"
import { cleanExample, startupExample, uninstallExample } from "./examples.ts"
import { catalog, startup, candidate, restrictions } from "./review.ts"
import { cleanModel, suffixes } from "./cleanModel.ts"
import { needsPreview, refreshFocus, retain } from "./request.ts"
import { can, diagnostic, impact, localTime, menuIndex, receiptHeading, outside, reconcile, validSettings } from "./policy.ts"
import { colors, ink, luminance } from "./diskModel.ts"

test("dual impact uses only unique eligible isolation, with zero distinct from N/A",()=>{
  const data=cleanExample()
  const {available}=catalog(data)
  const row=available.get("clean0")
  const run=startup(startupExample().items[0])
  assert.deepEqual(impact([row,row,run]),{reclaimableBytes:row.reclaimableBytes,immediateReleaseBytes:0})
  assert.equal(impact([run]),undefined)
  assert.equal(impact([{...row,reason:"stale"}]),undefined)
  assert.equal(impact([{...row,reclaimableBytes:0}]).reclaimableBytes,0)
  assert.equal(impact([...available.values()]).reclaimableBytes,cleanModel(data,available).estimate)
})

test("selection outside search ignores pagination, repeated IDs, and startup",()=>{
  const {available}=catalog(cleanExample())
  const list=[...available.values()]
  const visible=new Set(list.slice(1).map(i=>i.id))
  assert.deepEqual([...outside([...list,list[0],startup(startupExample().items[0])],visible)],["clean0"])
})

test("refresh asks again if count changed, cancelled preview retains all sources",()=>{
  const current=catalog(cleanExample(),undefined,startupExample())
  const ids=new Set(["clean0","start0"])
  assert.equal(needsPreview(0),false)
  assert.equal(needsPreview(1),true)
  assert.equal(needsPreview(2,1),true)
  assert.deepEqual(retain(ids,current.available),ids)
  assert.equal(needsPreview(1,1),false)
  const stale=catalog(cleanExample(),undefined,startupExample(),["startup"])
  assert.deepEqual([...retain(ids,stale.available)],["clean0"])
})

test("same-name files show shortest differing parent, up to the volume",()=>{
  const rows=["C:/foo/t","D:/foo/t","C:/bar/t","C:/z"].map(p=>({displayName:"cache.tmp",displayPath:p+"/cache.tmp"}))
  const map=suffixes(rows)
  assert.deepEqual(rows.map(r=>map.get(r)),["C:\\foo\\t","D:\\foo\\t","bar\\t","z"])
  assert.equal(suffixes(rows.slice(0,1)).size,0)
})

test("navigation uses the real menu length",()=>{
  for (const n of [1,4,5,7]) {
    assert.equal(menuIndex("Home",2,n),0)
    assert.equal(menuIndex("End",0,n),n-1)
    assert.equal(menuIndex("ArrowUp",0,n),n-1)
    assert.equal(menuIndex("ArrowDown",n-1,n),0)
    assert.equal(menuIndex("Enter",0,n),undefined)
  }
})

test("settings require a writable session, approved action, and integers within range",()=>{
  const ok={mode:"fullWriteUser",readOnly:false,allowedActions:["settingsSave"]}
  assert.ok(can(ok,"settingsSave"))
  assert.equal(can(ok,"revealInExplorer"),false)
  for(const mode of ["readOnlyBuild","readOnlyCli","readOnlyDev","readOnlyPreference","readOnlyCorrupt"])
    assert.equal(can({...ok,mode},"settingsSave"),false)
  const base={scan:{tempAgeDays:7},limitMib:2048,remindAtPercent:80,retentionDays:14}
  assert.ok(validSettings(base))
  for(const [name,min,max] of [["limitMib",256,1048576],["remindAtPercent",50,95],["retentionDays",1,365],["tempAgeDays",1,365]]) {
    for(const v of [min-1,min,min+.1,max,max+1,NaN])
      assert.equal(validSettings({...base,...(name==="tempAgeDays"?{scan:{tempAgeDays:v}}:{[name]:v})}),v===min||v===max)
  }
  const text=diagnostic({...ok,version:"1.0.0",blockedReasons:["secret"],name:"user"},23)
  assert.match(text,/1.0.0/)
  assert.doesNotMatch(text,/secret|user|采样时刻/)
})

test("high risk stays separate, system and inconsistent identities never get a path to review",()=>{
  const c=cleanExample(),s=startupExample()
  const rules=catalog(c,uninstallExample(),s)
  assert.ok(rules.high.has("clean5")&&!rules.available.has("clean5"))
  assert.ok(!rules.high.has("app1")&&!rules.available.has("start1"))
  const row=candidate(c.candidates[5])
  for(const other of [{...row,admin:true},{...row,risk:"medium"},{...row,path:"changed"}])
    assert.equal(restrictions([row,other]).high.size,0)
  assert.ok(startup({...s.items[0],canToggle:false}).reason)
  assert.ok(startup({...s.items[0],controlState:"unknown"}).reason)
})

test("top ten is global, unique, decreasing, positive and excludes raised risk",()=>{
  const c=cleanExample()
  const first=c.candidates[0]
  c.candidates=Array.from({length:15},(_,i)=>({...first,id:"c"+i,size:{...first.size,reclaimableBytes:i}}))
  c.candidates.push({...c.candidates[14],risk:"medium"},c.candidates[13])
  const m=cleanModel(c,catalog(c).available)
  assert.deepEqual(m.top.map(i=>i.size.reclaimableBytes),[13,12,11,10,9,8,7,6,5,4])
  assert.equal(cleanModel(c,new Map()).top.length,0)
})

test("incomplete receipt keeps missing outcomes unverified, excludes preflight conflicts",()=>{
  const plan={items:[{id:"a"},{id:"b"},{id:"c",blockedReason:"conflict"}]}
  const result=reconcile(plan,{total:3,items:[{id:"a",outcome:"failed"}]})
  assert.deepEqual(result.items.map(i=>i.outcome),["failed","unverified"])
  assert.equal(result.missing,1)
})

test("treemap labels and inner focus ring exceed minimum contrast",()=>{
  assert.equal(new Set(colors).size,6)
  assert.equal(ink,"#F5F8FC")
  for(const color of colors) {
    const bright=color.replace(/[0-9A-F]{2}/gi,v=>Math.ceil(parseInt(v,16)*.975+255*.025).toString(16))
    for(const bg of [color,bright])
      assert.ok((luminance(ink)+.05)/(luminance(bg)+.05)>=5.2,bg)
  }
})

test("P31 returns focus after commit once to the invoking button only on explicit dismissal",()=>{
  const focus=refreshFocus(),calls=[]
  const button=name=>({isConnected:true,offsetWidth:110,closest:()=>null,focus:opts=>calls.push([name,opts])})
  focus.record("clean",button("重新扫描"))
  focus.record("startup",button("检查建议"))
  focus.dismiss("startup",true)
  assert.deepEqual(calls,[])
  focus.commit()
  focus.commit()
  assert.deepEqual(calls,[["检查建议",{preventScroll:true}]])
  focus.dismiss("clean",true)
  focus.commit()
  assert.deepEqual(calls[1],["重新扫描",{preventScroll:true}])
  for(const change of [{disabled:true},{isConnected:false},{offsetWidth:0},{closest:()=>({})}]){
    focus.record("clean",{...button("unavailable"),...change})
    focus.dismiss("clean",true)
    focus.commit()
  }
  focus.record("clean",button("navigation"))
  focus.dismiss("clean",false)
  focus.commit()
  assert.equal(calls.length,2)
})

test("backup and audit share local wall time and retain UTC for inspection",()=>{
  const ms=new Date(2027,0,2,9,4,5,123).getTime()
  const stamp=localTime(ms)
  assert.match(stamp.text,/^2027-01-02 09:04:05 UTC[+-]\d{1,2}(:\d{2})?$/)
  const [,sign,h,m]=stamp.text.match(/UTC([+-])(\d+)(?::(\d+))?$/)
  assert.ok((sign==="-"?-1:1)*(Number(h)*60+Number(m??0))===-new Date(ms).getTimezoneOffset())
  assert.equal(stamp.utc,new Date(ms).toISOString())
  assert.equal(localTime(NaN).text,"时间未知")
})

test("receipt headings separate exception count from recovery suggestions",()=>{
  assert.equal(receiptHeading(false,12),"例外 12 项")
  assert.equal(receiptHeading(true,1),"成功 1 项")
})

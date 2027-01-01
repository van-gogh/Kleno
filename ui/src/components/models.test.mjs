// SPDX-License-Identifier: GPL-3.0-or-later
import assert from "node:assert/strict"
import test from "node:test"
import { cleanModel, lockReason } from "./cleanModel.ts"
import { cleanExample, diskExample, monitorExample } from "./examples.ts"
import { catalog } from "./review.ts"
import { diskIndex, diskLevel, inside } from "./diskModel.ts"
import { mergeSamples, series } from "./telemetry.ts"

test("category overlap, repeated titles, orphan and blocked IDs do not inflate estimates", () => {
  const data = cleanExample()
  const first = data.candidates[0]
  data.candidates.push(first)
  data.categories = ["A","B"].map(id => ({id,title:"缓存",candidateIds:[first.id,first.id,"clean5"]}))
  const model = cleanModel(data,catalog(data).available)
  assert.equal(model.rows.length,10)
  assert.equal(model.count,8)
  assert.equal(model.groups.length,3)
  assert.notEqual(model.groups[0].name,model.groups[1].name)
  for (const group of model.groups.slice(0,2)) assert.equal(model.total(group.list),first.size.reclaimableBytes)
  assert.equal(cleanModel(data,new Map()).total(model.rows),0)
})

test("lock checks require a current addressable file and native mode", () => {
  const c = cleanExample().candidates[0]
  assert.equal(lockReason(c,false,false),undefined)
  assert.ok(lockReason(c,true,false))
  assert.ok(lockReason(c,false,true))
  assert.ok(lockReason({...c,id:""},false,false))
  for (const key of ["isCloudPlaceholder","isReparsePoint"])
    assert.ok(lockReason({...c,size:{...c.size,[key]:true}},false,false))
})

test("direct disk sums, 80-item expansion, zero values, missing parents and cycles", () => {
  const {nodes}=diskExample()
  const {children}=diskIndex(nodes)
  const files=children.get(nodes[0].id)
  const first=diskLevel(files,"实占",80)
  assert.equal(first.total,nodes[0].size.allocatedBytes)
  assert.equal(first.tiles.length,81)
  assert.equal(first.tiles.reduce((s,t)=>s+t.value,0),first.total)
  assert.equal(diskLevel(files,"实占",160).tiles.length,106)
  assert.equal(diskLevel([files[1]],"预计可回收",80).tiles.length,0)
  const bad=["b","a","missing"].map((parentId,i)=>({...nodes[0],id:"abc"[i],parentId}))
  const index=diskIndex(bad)
  assert.equal(index.ungrouped.size,2)
  assert.equal(index.trail(bad[0]).length,2)
  assert.equal(index.children.get(null).length,2)
  const rect={x0:20,y0:40,x1:120,y1:90}
  assert.equal(inside(20,40,rect),false)
  assert.equal(inside(19,50,rect),false)
  assert.ok(inside(50,50,rect))
})

test("timestamp deduplication, sample bound, empty read and discontinuities", () => {
  const {samples}=monitorExample()
  const merged=mergeSamples(samples,samples.slice().reverse())
  assert.equal(merged.length,120)
  assert.deepEqual(mergeSamples(merged,[]),merged)
  assert.deepEqual(mergeSamples([],[]),[])
  const values=series([samples[1],samples[5]],"cpuPercent")
  assert.equal(values[1][1],null)
  assert.equal(values.length,3)
  assert.equal(series([{...samples[0],cpuPercent:null}],"cpuPercent")[0][1],null)
})

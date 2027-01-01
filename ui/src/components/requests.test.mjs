// SPDX-License-Identifier: GPL-3.0-or-later
import assert from "node:assert/strict"
import test from "node:test"
import { requestGate, retain } from "./request.ts"
import { catalog, application, candidate, eligible, startup } from "./review.ts"
import { cleanExample, uninstallExample, startupExample } from "./examples.ts"

test("one outstanding read per shared source, abandoned response cannot settle later requests", () => {
  const gate = requestGate()
  const first = gate.begin()
  assert.equal(gate.begin(), undefined)
  gate.stop()
  assert.equal(gate.begin(), undefined)
  assert.equal(gate.finish(first), false)
  const second = gate.begin()
  assert.notEqual(first, second)
  assert.equal(gate.finish(first), false)
  assert.equal(gate.finish(second), true)
})

test("source expiration, default zero and conflict revalidation", () => {
  const c = cleanExample(), s = startupExample()
  const row = c.candidates[0]
  row.selected = true
  const current = catalog(c, undefined, s)
  assert.equal(retain(new Set(),current.available).size,0)
  const picks = new Set([row.id,"start1"])
  const next = catalog(c, undefined, s, ["clean"])
  assert.deepEqual([...retain(picks,next.available)],["start1"])
  assert.equal(eligible([candidate(row),candidate({...row,displayPath:"other"})]).size,0)
  s.items[0].id = row.id
  assert.equal(catalog(c,undefined,s).available.has(row.id),false)
  for (const id of ["","  "]) assert.equal(eligible([candidate({...row,id})]).size,0)
  assert.equal(eligible([startup({...s.items[0],protectedReason:"系统"})]).size,0)
})

test("all application and leftover routes are closed, including orphan and conflicting parents", () => {
  for (const wsl of ["none","feature","distroData","orphanedShortcut"]) {
    const u = uninstallExample()
    const app = u.apps[0]
    app.wsl = wsl
    if (wsl !== "none") assert.match(application(app).reason,/WSL/)
    assert.equal(catalog(undefined,u).available.size,0)
    app.source = "unregistered"
    assert.equal(catalog(undefined,u).available.size,0)
    u.apps.push(app)
    assert.match(catalog(undefined,u).leftover(u.leftovers[0]).reason,/冲突/)
    u.apps = []
    assert.match(catalog(undefined,u).leftover(u.leftovers[0]).reason,/未匹配/)
  }
})

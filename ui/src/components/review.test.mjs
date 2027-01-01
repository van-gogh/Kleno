// SPDX-License-Identifier: GPL-3.0-or-later
import assert from "node:assert/strict"
import test from "node:test"
import { application, candidate, eligible, startup } from "./review.ts"
import { cleanExample, uninstallExample, startupExample } from "./examples.ts"

test("blocked items cannot re-enter through another module or a stale selection", () => {
  const base = cleanExample().candidates[0]
  const normal = candidate(base)
  assert.equal(eligible([normal, normal]).size, 1)
  const high = { ...normal, risk: "high" }
  assert.equal(eligible([high, normal]).size, 0)
  assert.equal(eligible([normal, high]).size, 0)
  for (const change of [{ risk: "protected" }, { protectedReason: "系统文件" }, { reversibility: "readOnly" }]) {
    const blocked = candidate({ ...base, ...change, selected: true })
    assert.equal(eligible([normal, blocked, normal]).size, 0)
  }
})

test("WSL protection covers leftovers, and non-Run startup entries are view-only", () => {
  const { apps, leftovers } = uninstallExample()
  const app = application(apps.find(a => a.wsl !== "none"))
  const leftover = candidate(leftovers[0].candidate, app.reason)
  assert.equal(eligible([app, leftover]).size, 0)
  const { items } = startupExample()
  assert.deepEqual([...eligible(items.map(startup)).keys()], ["start0", "start1"])
})

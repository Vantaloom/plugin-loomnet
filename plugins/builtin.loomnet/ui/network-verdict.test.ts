import assert from "node:assert/strict"
import { test } from "node:test"

import { hubState, isProxyProblem, leadingCheck } from "./network-verdict"

test("Hub 那一行分得清没登录、还在连和连不上", () => {
  const at = (connected: boolean, lastError = "") => hubState({ connected, lastError }).kind
  assert.equal(hubState(undefined).kind, "checking")
  assert.equal(at(true), "connected")
  assert.equal(at(false, "[signed-out] 还没有登录 Hub：登录已失效"), "signed-out")
  assert.equal(at(false), "connecting")
  const refused = hubState({ connected: false, lastError: "[proxy-refused] 代理不允许这个连接：403" })
  assert.ok(refused.kind === "failed" && isProxyProblem(refused.why))
})

test("先说没解决的那一项", () => {
  const open = { tone: "ok", tag: "", conclusion: "可以连进来" } as const
  const blocked = { tone: "warn", tag: "", conclusion: "只能主动连出" } as const
  assert.equal(leadingCheck([{ tone: "warn", tag: "" }, open, blocked]), blocked)
  assert.equal(leadingCheck([{ tone: "warn", tag: "" }, open]), open)
  assert.equal(leadingCheck([]), undefined)
})

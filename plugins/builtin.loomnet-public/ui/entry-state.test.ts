import assert from "node:assert/strict"
import { test } from "node:test"

import { problemText } from "../../../ui/reason"
import { entryState } from "./entry-state"

const at = (issue: string, listening = false, verified = 0n) => entryState({ issue, listening, verified })

test("没开、检测中、开好了", () => {
  assert.equal(at("").kind, "closed")
  assert.equal(at("", true).kind, "checking")
  assert.equal(at("", true, 1n).kind, "open")
})

test("端口被占用时带上换哪个", () => {
  const got = at("[port-in-use?owner=nginx&port=443&suggest=8443] 入口的端口被别的程序占用：…")
  assert.ok(got.kind === "port")
  assert.equal(got.suggest, 8443)
  assert.equal(got.why.params.owner, "nginx")
})

test("没有编号的报错也要说出来", () => {
  const got = at("入口已改变或验证过期，请重新测试", true)
  assert.ok(got.kind === "failed")
  assert.equal(problemText(got.why.raw), "入口已改变或验证过期，请重新测试")
})

test("外面连不进来，和入口以外的问题分开", () => {
  assert.equal(at("[public-port-closed] 对方的入口没有回应", true).kind, "unreachable")
  assert.equal(at("[signed-out] 还没有登录 Hub", true, 1n).kind, "hub")
  assert.equal(at("[proxy-auth] 代理的账号或密码不对：HTTP 407").kind, "hub")
  assert.equal(at("[nic-offline] 选定的网卡没有连上网：以太网").kind, "failed")
})

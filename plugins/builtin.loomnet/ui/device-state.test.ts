import assert from "node:assert/strict"
import { test } from "node:test"

import { parseReason, problemText } from "../../../ui/reason"
import { LoomEdgeAuthState } from "@vantaloom/contracts"
import { canAccessMachine, deviceState, linkedFrom } from "./device-state"

test("inbound connectivity never grants outbound access", () => {
  const peer = { isSelf: false, isolated: false }
  const granted = { authState: LoomEdgeAuthState.GRANTED, connected: true }
  assert.equal(canAccessMachine(peer), false)
  assert.equal(canAccessMachine(peer, { ...granted, authState: LoomEdgeAuthState.DENIED }), false)
  assert.equal(canAccessMachine(peer, { ...granted, connected: false }), false)
  assert.equal(canAccessMachine({ ...peer, isolated: true }, granted), false)
  assert.equal(canAccessMachine(peer, granted), true)
  assert.equal(canAccessMachine({ ...peer, isSelf: true }), true)
})

const offline = { online: false, isolated: false }
const down = (lastError: string) => ({ connected: false, lastError })

test("没有原因就是还在试，有原因就照原因说", () => {
  assert.equal(deviceState(offline, down(""), undefined).kind, "connecting")
  assert.equal(deviceState(offline, down("[auth-pending] 等待对方批准"), undefined).kind, "waiting")
  const failed = deviceState(offline, down("[public-port-closed] 对方的入口没有回应：i/o timeout"), undefined)
  assert.ok(failed.kind === "failed")
  assert.equal(failed.why.detail, "i/o timeout")
})

test("对方能连过来，不等于本机能连过去", () => {
  const online = { online: true, isolated: false }
  const inbound = { connected: true, lastError: "" }
  assert.equal(deviceState(online, down("[auth-pending] 等待对方批准"), inbound).kind, "waiting")
  assert.equal(deviceState(online, undefined, inbound).kind, "connected")
  assert.equal(deviceState(online, undefined, undefined).kind, "connected")
})

test("隔离的电脑不显示连接失败", () => {
  assert.equal(deviceState({ online: false, isolated: true }, down("[auth-denied] 对方没有同意"), undefined).kind, "isolated")
})

test("原因按语言和参数显示", () => {
  const busy = "[port-in-use?owner=nginx.exe&port=443&suggest=8443] 入口的端口被别的程序占用：bind"
  assert.equal(problemText(busy, "zh"), "443 端口被 nginx.exe 占用")
  assert.equal(problemText(busy, "en"), "Port 443 is used by nginx.exe")
  assert.equal(problemText("[port-in-use?port=443] 入口的端口被别的程序占用", "zh"), "443 端口被别的程序占用")
  assert.equal(problemText("[udp-blocked?side=other] 这个网络挡住了直接打洞", "zh"), "对方的网络挡住了直接打洞")
  assert.equal(problemText("[udp-blocked?side=this] 这个网络挡住了直接打洞", "zh"), "这个网络挡住了直接打洞")
})

test("区分打洞探测和握手超时，保留故障教程编号", () => {
  const probe = "[direct-failed?side=other&stage=probe] 超时"
  assert.equal(parseReason(probe)?.code, "direct-failed")
  assert.match(problemText(probe, "zh"), /未收到有效对端探测包/)
  assert.match(problemText("[direct-failed?stage=handshake] 超时", "en"), /QUIC handshake/)
  assert.equal(problemText("[direct-failed?stage=unknown] 超时", "zh"), "直接连接没有成功")
})

test("不认识的编号显示后端的原话，没有编号的照原样", () => {
  assert.equal(problemText("[brand-new] 新原因：细节", "en"), "新原因：细节")
  assert.equal(problemText("connection reset", "zh"), "connection reset")
  assert.equal(parseReason(""), null)
})

test("只有对方连过来的线，也算连着", () => {
  const edges = [{ fromNodeId: "a", connected: true }, { fromNodeId: "b", connected: false }]
  assert.equal(linkedFrom({ id: "a", online: false }, edges), edges[0])
  assert.equal(linkedFrom({ id: "b", online: false }, edges), undefined)
  assert.equal(linkedFrom({ id: "a", online: true }, edges), undefined)
})

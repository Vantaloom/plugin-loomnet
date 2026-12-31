import assert from "node:assert/strict"
import { test } from "node:test"
import { create } from "@bufbuild/protobuf"
import { LoomEdgeAuthState, LoomNetSnapshotSchema, LoomTransportKind } from "@vantaloom/contracts"
import { connectionReport } from "./diagnostic-report"

test("export retains direction, remote cause and relay status without raw values", () => {
  const privateText = "hidden-value"
  const snap = create(LoomNetSnapshotSchema, {
    hub: { connected: false, lastError: "[hub-unreachable] hidden-value", hubEndpoint: privateText },
    machines: [{
      id: privateText, name: privateText, os: "windows/amd64", routePreference: "via:hidden-value",
      spkiFingerprint: privateText, endpoints: [privateText],
      candidateRoutes: [{ transport: LoomTransportKind.RELAY, hopNodeIds: [privateText], endpoint: privateText }],
    }],
    outboundEdges: [{ toNodeId: privateText, authState: LoomEdgeAuthState.PENDING, lastError: "[hidden-value] hidden-value" }],
    inboundEdges: [{
      fromNodeId: privateText, authState: LoomEdgeAuthState.GRANTED,
      lastError: "[direct-failed?side=other&stage=probe&owner=hidden-value] hidden-value",
    }],
  })
  const report = connectionReport(snap, snap.machines[0]!, "1.0.15", privateText)
  assert.equal(report.app, "1.0.15")
  assert.equal(report.hub?.error?.code, "hub-unreachable")
  assert.equal(report.routes[0]?.transport, "RELAY")
  assert.equal(report.outbound?.authorization, "PENDING")
  assert.deepEqual(report.inbound?.error, { code: "direct-failed", stage: "probe", side: "other" })
  assert.equal(JSON.stringify(report).includes(privateText), false)
})

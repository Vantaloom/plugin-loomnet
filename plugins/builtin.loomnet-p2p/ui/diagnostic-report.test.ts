import assert from "node:assert/strict"
import { test } from "node:test"
import { create } from "@bufbuild/protobuf"
import { GetP2pSnapshotResponseSchema } from "@vantaloom/contracts"
import { lastPunch, punchReport } from "./diagnostic-report"

test("legacy and idle peers remain distinct", () => {
  assert.equal(lastPunch(punchReport(create(GetP2pSnapshotResponseSchema), "peer")).kind, "legacy")
  const empty = create(GetP2pSnapshotResponseSchema, { diagnostics: {} })
  assert.equal(lastPunch(punchReport(empty, "peer")).kind, "empty")
})

test("separate send failures, missing replies, rejected packets, handshake and a shared-address win", () => {
  const response = create(GetP2pSnapshotResponseSchema, {
    diagnostics: { attempts: [{ stage: "probe", outcome: "direct-failed", paths: [{ sendErrors: 1 }] }] },
  })
  const attempt = response.diagnostics!.attempts[0]!
  const latest = () => lastPunch(punchReport(response, "peer"))
  assert.equal(latest().kind, "sendFailed")
  attempt.paths[0]!.sent = 20
  assert.equal(latest().kind, "probe")
  attempt.rejectedPackets = 1
  assert.equal(latest().kind, "rejected")
  attempt.paths[0]!.acknowledgements = 2
  attempt.stage = "handshake"
  assert.equal(latest().kind, "handshake")
  attempt.stage = "connected"
  attempt.outcome = "success"
  attempt.connectedPath = "shared"
  assert.equal(latest().latest?.connectedPath, "shared")
})

test("socket observations do not count as verified traffic from the peer", () => {
  const response = create(GetP2pSnapshotResponseSchema, {
    diagnostics: { attempts: [{
      stage: "probe", outcome: "direct-failed", paths: [{ sent: 9 }],
      probeWindow: { mappedSent: 9, mappedDial: true, mappedDialError: "timeout" },
    }] },
  })
  const window = response.diagnostics!.attempts[0]!.probeWindow!
  const latest = () => lastPunch(punchReport(response, "peer"))
  assert.equal(latest().kind, "silent")
  window.socketPackets = 4
  assert.equal(latest().kind, "noPunch")
  window.mappingCheck = "stable"
  assert.equal(latest().kind, "stunOnly")
  window.mappingCheck = "changed"
  assert.equal(latest().kind, "mappingShift")
  window.mappingCheck = "stable"
  window.punchPackets = window.unmatchedPackets = 1
  assert.equal(latest().kind, "probe")
  assert.equal(latest().totals?.received, 0)
  assert.equal(latest().latest?.probeWindow?.mappedSent, 9)
})

test("report separates standard STUN reachability without exposing custom servers or ports", () => {
  const response = create(GetP2pSnapshotResponseSchema, {
    snapshot: { natProfile: { witnesses: [
      { stunServer: "one.invalid:3478" },
      { stunServer: "two.invalid:3478" },
      { stunServer: "one.invalid:41289", reachable: true },
    ] } },
  })
  const report = punchReport(response, "peer")
  assert.deepEqual(report.nat?.stunByPort, {
    standard: { total: 2, reachable: 0 },
    other: { total: 1, reachable: 1 },
  })
  assert.doesNotMatch(JSON.stringify(report), /invalid|41289/)
})

test("report bounds and allowlists even unexpected provider fields", () => {
  const value = "hidden-value"
  const response = create(GetP2pSnapshotResponseSchema, {
    snapshot: {
      listenAddr: value, config: { stunServers: [value] },
      natProfile: { localCandidates: [value], witnesses: [{ stunServer: value, mappedAddr: value, errorMessage: value }] },
      sessions: [{ connected: true, peerId: value, spkiFingerprint: value, strategyUsed: value, remoteAddr: value }],
    },
    diagnostics: {
      sessions: [{ path: value, closeReason: value, firstRequestResult: value }],
      attempts: Array.from({ length: 100 }, () => ({
        outcome: value, stage: value, sendError: value, dialError: value, stageMs: { [value]: 1 },
        probeWindow: { routeComparison: value, mappedDialError: value, mappingCheck: value },
        paths: Array.from({ length: 100 }, () => ({ path: value })),
      })),
    },
  })
  const report = punchReport(response, value)
  const text = JSON.stringify(report, null, 2)
  assert.equal(report.attempts.length, 8)
  assert.ok(text.length < 32768)
  assert.equal(text.includes(value), false)
})

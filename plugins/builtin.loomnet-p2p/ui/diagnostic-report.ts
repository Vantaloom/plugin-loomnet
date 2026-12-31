import { NatBehaviorClass, type GetP2pSnapshotResponse, type P2pAttempt, type StunWitnessSample } from "@vantaloom/contracts"
import { category, reasonCode } from "../../../ui/diagnostics"

const STAGES = ["queue", "coordinator", "authorization", "nat", "outboundFirst", "offer", "signal", "answer", "probe", "mappedDial", "handshake", "connected"]
const PATHS = ["loopback", "shared", "private", "public-v4", "public-v6", "other"]
const ERRORS = ["failed", "timeout", "unreachable", "permission", "refused", "cancelled"]

function attempt(r: P2pAttempt) {
  const outcome = reasonCode(r.outcome)
  const w = r.probeWindow
  return {
    startedMs: Number(r.startedUnixMs),
    offerMs: Number(r.offerUnixMs),
    inbound: r.inbound,
    manual: r.manual,
    elapsedMs: r.elapsedMs,
    stage: category(r.stage, STAGES),
    stageMs: Object.fromEntries(STAGES.filter((s) => Object.hasOwn(r.stageMs, s)).map((s) => [s, r.stageMs[s]])),
    outcome: outcome === "unknown" ? category(r.outcome, ["running", "success", ...ERRORS]) : outcome,
    localNat: NatBehaviorClass[r.localNat],
    remoteNat: NatBehaviorClass[r.remoteNat],
    probeWindow: w && {
      socketPackets: w.socketPackets,
      stunPackets: w.stunPackets,
      punchPackets: w.punchPackets,
      unmatchedPackets: w.unmatchedPackets,
      malformedPackets: w.malformedPackets,
      mappedSent: w.mappedSent,
      mappedSendErrors: w.mappedSendErrors,
      predictedSent: w.predictedSent,
      predictedSendErrors: w.predictedSendErrors,
      hasMapping: w.hasMapping,
      mappingCheck: w.mappingCheck ? category(w.mappingCheck, ["stable", "changed", "no-reply"]) : undefined,
      mappingAgeMs: w.mappingAgeMs,
      mappingChanged: w.mappingChanged,
      reachableWitnesses: w.reachableWitnesses,
      routeComparison: category(w.routeComparison, ["same-source", "different-source"]),
      mappedDial: w.mappedDial,
      mappedDialError: w.mappedDialError ? category(w.mappedDialError, ERRORS) : undefined,
    },
    paths: r.paths.slice(0, PATHS.length).map((p) => ({
      path: category(p.path, PATHS), candidates: p.candidates, sent: p.sent,
      sendErrors: p.sendErrors, received: p.received, acknowledgements: p.acknowledgements, ackErrors: p.ackErrors,
    })),
    rejected: r.rejectedPackets,
    sendError: r.sendError ? category(r.sendError, ERRORS) : undefined,
    dialAttempts: r.dialAttempts,
    dialFailures: r.dialFailures,
    dialError: r.dialError ? category(r.dialError, ERRORS) : undefined,
    connectedPath: r.connectedPath ? category(r.connectedPath, PATHS) : undefined,
  }
}

// Only export counts. Custom server names and ports can identify a network.
function stunByPort(witnesses: readonly StunWitnessSample[]) {
  const standard = { total: 0, reachable: 0 }
  const other = { total: 0, reachable: 0 }
  for (const witness of witnesses) {
    const group = witness.stunServer.endsWith(":3478") ? standard : other
    group.total++
    if (witness.reachable) group.reachable++
  }
  return { standard, other }
}

export function punchReport(response: GetP2pSnapshotResponse, peerId: string) {
  const { snapshot, diagnostics } = response
  const nat = snapshot?.natProfile
  const session = snapshot?.sessions.find((s) => s.peerId === peerId && s.connected)
  return {
    enabled: snapshot?.config?.enabled,
    autoConnect: snapshot?.config?.autoMeshDirectUpgrade,
    ipv6Enabled: snapshot?.config?.enableIpv6,
    listening: Boolean(snapshot?.listenAddr),
    nat: nat ? {
      behavior: NatBehaviorClass[nat.behavior],
      probedMs: Number(nat.probedAtUnixMs),
      ipv6: nat.ipv6GuaAvailable,
      portBlock: nat.pbaBlockSize,
      candidates: nat.localCandidates.length,
      witnesses: nat.witnesses.length,
      reachable: nat.witnesses.filter((w) => w.reachable).length,
      stunByPort: stunByPort(nat.witnesses),
      mappings: new Set(nat.witnesses.filter((w) => w.reachable && w.mappedAddr).map((w) => w.mappedAddr)).size,
    } : null,
    session: session ? {
      strategy: category(session.strategyUsed, ["ipv6-direct", "lan-hairpin", "reverse-dial", "sync-cone-punch",
        "linear-delta-punch", "birthday-paradox", "inbound-punch", "mapped-quic"]),
      establishedMs: Number(session.establishedAtUnixMs),
      rttMs: session.rttMs,
    } : null,
    historyAvailable: Boolean(diagnostics),
    sessions: diagnostics?.sessions.slice(0, 8).map((s) => ({
      establishedMs: Number(s.establishedMs),
      path: category(s.path, PATHS),
      outboundDial: s.outboundDial,
      firstRequestMs: Number(s.firstRequestMs),
      firstRequestResult: s.firstRequestResult ? category(s.firstRequestResult, ["running", "response", ...ERRORS]) : undefined,
      closedMs: Number(s.closedMs),
      closeReason: s.closeReason ? category(s.closeReason, ["heartbeat", "replaced", "local-closed", "peer-closed", ...ERRORS]) : undefined,
    })) ?? [],
    connecting: diagnostics?.connecting,
    failures: diagnostics?.consecutiveFailures,
    retryAtMs: Number(diagnostics?.retryAtUnixMs ?? 0),
    attempts: diagnostics?.attempts.slice(0, 8).map(attempt) ?? [],
  }
}

export function lastPunch(report: ReturnType<typeof punchReport>) {
  const latest = report.attempts[0]
  if (!latest) return { kind: report.historyAvailable ? "empty" : "legacy" }
  const totals = { sent: 0, received: 0, ack: 0, errors: 0 }
  for (const path of latest.paths) {
    totals.sent += path.sent
    totals.received += path.received
    totals.ack += path.acknowledgements
    totals.errors += path.sendErrors
  }
  let kind = latest.stage
  if (latest.outcome === "running") kind = "running"
  else if (latest.stage === "probe") {
    if (latest.rejected && !totals.received && !totals.ack) kind = "rejected"
    else if (!totals.sent && totals.errors) kind = "sendFailed"
    else if (!totals.sent) kind = "noSend"
    else if (totals.received || totals.ack) kind = "verified"
    else if (latest.probeWindow?.mappingCheck === "changed") kind = "mappingShift"
    else if (latest.probeWindow?.mappingCheck === "stable" && !latest.probeWindow.punchPackets) kind = "stunOnly"
    else if (latest.probeWindow?.socketPackets === 0) kind = "silent"
    else if (latest.probeWindow?.punchPackets === 0) kind = "noPunch"
  }
  return { kind, totals, latest }
}

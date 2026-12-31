import { LoomEdgeAuthState, LoomTransportKind, type LoomDirectionalEdge, type LoomMachineNode, type LoomNetSnapshot } from "@vantaloom/contracts"
import { category, reasonCode } from "../../../ui/diagnostics"
import { parseReason } from "../../../ui/reason"

function failure(text: string) {
  if (!text) return undefined
  const why = parseReason(text)
  return {
    code: reasonCode(why?.code ?? ""),
    side: category(why?.params.side, ["this", "other"]),
    stage: category(why?.params.stage, ["probe", "handshake"]),
  }
}

function direction(edge: LoomDirectionalEdge | undefined) {
  if (!edge) return null
  return {
    authorization: LoomEdgeAuthState[edge.authState],
    connected: edge.connected,
    transport: LoomTransportKind[edge.transport],
    hops: edge.viaHopNodeIds.length,
    rttMs: edge.rttMs,
    lastHandshakeMs: Number(edge.lastHandshakeUnixMs),
    updatedMs: Number(edge.updatedAtUnixMs),
    error: failure(edge.lastError),
    streams: Number(edge.traffic?.totalStreams ?? 0),
    errors: Number(edge.traffic?.errorCount ?? 0),
  }
}

function version(value?: string) {
  return value && /^v?\d{1,5}\.\d{1,5}\.\d{1,5}$/.test(value) ? value : null
}

function platform(os?: string) {
  const [name, arch] = os?.toLowerCase().split("/") ?? []
  return {
    platform: category(name, ["windows", "linux", "darwin", "macos", "android", "ios"]),
    arch: category(arch, ["amd64", "arm64", "386", "arm"]),
  }
}

export function connectionReport(snap: LoomNetSnapshot, peer: LoomMachineNode, app?: string, plugin?: string) {
  const hub = snap.hub
  return {
    schema: "loomnet.connection/1",
    capturedMs: Date.now(),
    scope: "single-node",
    app: version(app),
    loomnet: version(plugin),
    os: platform(snap.machines.find((node) => node.isSelf)?.os),
    peerOS: platform(peer.os),
    isolated: peer.isolated,
    hub: hub ? {
      loggedIn: hub.loggedIn, connected: hub.connected, overlay: hub.overlayActive,
      checkedMs: Number(hub.lastCheckedUnixMs), error: failure(hub.lastError),
    } : null,
    outbound: direction(snap.outboundEdges.find((edge) => edge.toNodeId === peer.id)),
    inbound: direction(snap.inboundEdges.find((edge) => edge.fromNodeId === peer.id)),
    preference: peer.routePreference.startsWith("via:") ? "via"
      : category(peer.routePreference || "auto", ["auto", "lan", "p2p", "direct", "public"]),
    routeCount: peer.candidateRoutes.length,
    routes: peer.candidateRoutes.slice(0, 16).map((route) => ({
      transport: LoomTransportKind[route.transport], hops: route.hopNodeIds.length,
      reachable: route.reachable, active: route.active, rttMs: route.ewmaRttMs,
      penalty: route.failurePenalty, updatedMs: Number(route.lastUpdatedUnixMs),
    })),
  }
}

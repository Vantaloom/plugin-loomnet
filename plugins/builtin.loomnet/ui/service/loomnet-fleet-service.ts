import { create } from "@bufbuild/protobuf"
import {
  CommandMetaSchema,
  ConnectPeerTicketRequestSchema,
  DecideInboundAccessRequestSchema,
  GeneratePairingTicketRequestSchema,
  GetFleetSnapshotRequestSchema,
  GetHostEnvironmentRequestSchema,
  KernelHostService,
  LoomNetService as LoomNetRpcService,
  type LoomNetSnapshot,
  type LoomTrafficStats,
  NodeTargetSchema,
  ProbePeerRoutesRequestSchema,
  RemovePeerMachineRequestSchema,
  RequestDirectionalAccessRequestSchema,
  RevokeDirectionalAccessRequestSchema,
  SetMachineIsolationRequestSchema,
  SetPeerRoutePreferenceRequestSchema,
  UpdateLocalNodeProfileRequestSchema,
} from "@vantaloom/contracts"
import { type Context, Service } from "cordis"

import {
  LOOMNET_SERVICE,
  type LoomHubLink,
  type LoomMachine,
  type LoomnetService,
  mapProtoTransport,
  SELF_ONLY,
} from "../api"
import { canAccessMachine } from "../device-state"

/** 后端在设备或 Hub 连接有变化时发布，收到就重新取一次快照。 */
const FLEET_TOPIC = "loomnet.fleet"

const DEFAULT_HUB: LoomHubLink = {
  loggedIn: false,
  connected: false,
  overlay: false,
  lastCheckedAt: new Date(0).toISOString(),
}

export class LoomnetFleetService extends Service implements LoomnetService {
  static provide = LOOMNET_SERVICE

  private machineList: readonly LoomMachine[] = SELF_ONLY
  private readonly pendingReads = new Map<string, Promise<void>>()
  private readonly refreshAfterRead = new Set<string>()
  private hubState: LoomHubLink = DEFAULT_HUB
  private fleetTrafficState: LoomTrafficStats | null = null
  private snapshotsByNode = new Map<string, LoomNetSnapshot>()
  private isLive = false
  private syncedBootKey: string | null = null
  /** 换账号或停用后加一，晚到的回答作废。 */
  private epoch = 0
  private readonly listeners = new Set<() => void>()

  constructor(ctx: Context) {
    super(ctx, LOOMNET_SERVICE)

    const onBackendChange = () => {
      const conn = ctx.backend.getConnectionSnapshot()
      this.isLive = conn.connected
      if (conn.connected && conn.wireMode === "connect-v1") {
        const key = `${conn.bootId ?? "v3"}:${conn.lastConnectedAtMs ?? 0}`
        if (this.syncedBootKey !== key) {
          this.resetSnapshots()
          this.syncedBootKey = key
          void this.pullSnapshot("local")
        }
      } else {
        this.syncedBootKey = null
        this.resetSnapshots()
      }
      this.emit()
    }

    const unsubConn = ctx.backend.subscribeConnection(onBackendChange)
    const unsubTopic = ctx.backend.subscribeTopic(FLEET_TOPIC, () => {
      if (this.pendingReads.has("local")) this.refreshAfterRead.add("local")
      else void this.pullSnapshot("local")
    })
    onBackendChange()

    ctx.on?.("backend/account-switched", () => {
      this.resetSnapshots()
      this.syncedBootKey = null
      this.fleetTrafficState = null
      this.hubState = DEFAULT_HUB
      this.emit()
      onBackendChange()
    })

    ctx.effect(
      () => () => {
        this.resetSnapshots()
        unsubConn()
        unsubTopic()
      },
      "loomnet.lifecycle"
    )
  }

  private isConnectV1(): boolean {
    const conn = this.ctx.backend.getConnectionSnapshot()
    return conn.connected && conn.wireMode === "connect-v1"
  }

  private normNode(nodeId?: string): string {
    if (this.ctx.backend.normalizeNodeId) {
      return this.ctx.backend.normalizeNodeId(nodeId)
    }
    return (nodeId ?? "").trim() || "local"
  }

  private nodeHeaders(nodeId: string): HeadersInit | undefined {
    const clean = this.normNode(nodeId)
    return clean === "local" ? undefined : { "X-Vantaloom-Node-Id": clean }
  }

  private cmdMeta(nodeId: string) {
    const clean = this.normNode(nodeId)
    return create(CommandMetaSchema, {
      commandId: `cmd-loom-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      targetNodeId: clean,
    })
  }

  private rpc() {
    return this.ctx.backend.transport.client(LoomNetRpcService)
  }

  async hostEnvironment(nodeId: string, signal: AbortSignal) {
    const clean = this.normNode(nodeId)
    const client = this.ctx.backend.transport.client(KernelHostService)
    const res = await client.getHostEnvironment(
      create(GetHostEnvironmentRequestSchema, {
        target: create(NodeTargetSchema, { nodeId: clean }),
      }),
      { headers: this.nodeHeaders(clean), signal }
    )
    return res.snapshot
  }

  private resetSnapshots(): void {
    this.epoch++
    this.snapshotsByNode.clear()
    this.pendingReads.clear()
    this.refreshAfterRead.clear()
    this.machineList = SELF_ONLY
  }

  private emit(): void {
    for (const fn of [...this.listeners]) fn()
  }

  private applySnapshot(cleanNode: string, snap?: LoomNetSnapshot): void {
    if (!snap) return
    this.snapshotsByNode.set(cleanNode, snap)
    if (cleanNode !== "local") {
      this.emit()
      return
    }
    if (snap.hub) {
      this.hubState = {
        loggedIn: snap.hub.loggedIn,
        connected: snap.hub.connected,
        overlay: snap.hub.overlayActive,
        lastCheckedAt:
          snap.hub.lastCheckedUnixMs > 0n
            ? new Date(Number(snap.hub.lastCheckedUnixMs)).toISOString()
            : new Date().toISOString(),
        lastError: snap.hub.lastError || undefined,
      }
    }
    const outbound = new Map(snap.outboundEdges.map((edge) => [edge.toNodeId, edge]))
    const mapped: LoomMachine[] = snap.machines.map((m) => ({
      id: m.id,
      canonicalId: m.canonicalId || undefined,
      name: m.name,
      role: m.role,
      os: m.os,
      isSelf: m.isSelf,
      online: canAccessMachine(m, outbound.get(m.id)),
      isolated: m.isolated,
      transport: mapProtoTransport(m.transport),
      statusText: m.statusText,
      latencyMs: m.online && m.latencyMs >= 0 ? m.latencyMs : undefined,
      spkiFingerprint: m.spkiFingerprint || undefined,
      endpoints: m.endpoints,
      routePreference: m.routePreference || "auto",
      activeRouteId: m.activeRouteId || undefined,
      hopCount: m.hopCount > 0 ? m.hopCount : undefined,
      activePathNames: m.activePathNames,
      candidateRoutes: m.candidateRoutes,
      natSummary: m.natSummary || undefined,
      traffic: m.traffic,
    }))
    this.fleetTrafficState = snap.fleetTraffic ?? null
    this.machineList =
      mapped.length > 0
        ? mapped.sort((a, b) => Number(b.isSelf) - Number(a.isSelf))
        : SELF_ONLY
    this.emit()
  }

  private async pullSnapshot(nodeId = "local"): Promise<void> {
    if (!this.isConnectV1()) return
    const clean = this.normNode(nodeId)
    const pending = this.pendingReads.get(clean)
    if (pending) return pending
    const read = this.readSnapshot(clean)
    this.pendingReads.set(clean, read)
    try {
      await read
    } finally {
      if (this.pendingReads.get(clean) === read) {
        this.pendingReads.delete(clean)
        if (this.refreshAfterRead.delete(clean)) void this.pullSnapshot(clean)
      }
    }
  }

  private async readSnapshot(clean: string): Promise<void> {
    const epoch = this.epoch
    const previous = this.snapshotsByNode.get(clean)
    try {
      const res = await this.rpc().getFleetSnapshot(
        create(GetFleetSnapshotRequestSchema, {
          target: create(NodeTargetSchema, { nodeId: clean }),
        }),
        { headers: this.nodeHeaders(clean) }
      )
      if (this.epoch !== epoch || this.snapshotsByNode.get(clean) !== previous) return
      this.applySnapshot(clean, res.snapshot)
    } catch (err) {
      if (this.epoch !== epoch) return
      this.ctx.shell?.record(
        "loomnet",
        `读取设备拓扑快照失败 (${clean}): ${err instanceof Error ? err.message : String(err)}`
      )
    }
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener)
    return () => this.listeners.delete(listener)
  }

  machines = (): readonly LoomMachine[] => this.machineList

  machine = (id: string): LoomMachine | undefined =>
    this.machineList.find((m) => m.id === id || m.canonicalId === id)

  hub = (): LoomHubLink => this.hubState

  fleetTraffic = (): LoomTrafficStats | null => this.fleetTrafficState

  live = (): boolean => this.isLive

  snapshot = (nodeId = "local"): LoomNetSnapshot | null => {
    const clean = this.normNode(nodeId)
    const hit = this.snapshotsByNode.get(clean)
    if (!hit && this.isConnectV1()) {
      void this.pullSnapshot(clean)
    }
    return hit ?? null
  }

  refresh = async (nodeId = "local"): Promise<void> => {
    await this.pullSnapshot(nodeId)
  }

  updateSelfProfile = async (name: string, role = "", nodeId = "local"): Promise<void> => {
    const clean = this.normNode(nodeId)
    const res = await this.rpc().updateLocalNodeProfile(
      create(UpdateLocalNodeProfileRequestSchema, {
        meta: this.cmdMeta(clean),
        name,
        role,
      }),
      { headers: this.nodeHeaders(clean) }
    )
    this.applySnapshot(clean, res.snapshot)
  }

  generatePairingTicket = async (advertiseAddr = "", nodeId = "local"): Promise<string> => {
    const clean = this.normNode(nodeId)
    const res = await this.rpc().generatePairingTicket(
      create(GeneratePairingTicketRequestSchema, {
        meta: this.cmdMeta(clean),
        advertiseAddr,
      }),
      { headers: this.nodeHeaders(clean) }
    )
    return res.ticket
  }

  connectPeerTicket = async (ticket: string, customName = "", nodeId = "local"): Promise<void> => {
    const clean = this.normNode(nodeId)
    const res = await this.rpc().connectPeerTicket(
      create(ConnectPeerTicketRequestSchema, {
        meta: this.cmdMeta(clean),
        ticket,
        customName,
      }),
      { headers: this.nodeHeaders(clean) }
    )
    this.applySnapshot(clean, res.snapshot)
  }

  setRoutePreference = async (
    machineId: string,
    preference: string,
    nodeId = "local"
  ): Promise<void> => {
    const clean = this.normNode(nodeId)
    const res = await this.rpc().setPeerRoutePreference(
      create(SetPeerRoutePreferenceRequestSchema, {
        meta: this.cmdMeta(clean),
        machineId,
        preference,
      }),
      { headers: this.nodeHeaders(clean) }
    )
    this.applySnapshot(clean, res.snapshot)
  }

  probeRoutes = async (machineId = "", nodeId = "local"): Promise<void> => {
    await this.probe(machineId, nodeId, false)
  }

  reconnect = (machineId: string, nodeId: string) => this.probe(machineId, nodeId, true)

  private async probe(machineId: string, nodeId: string, reconnect: boolean) {
    const clean = this.normNode(nodeId)
    const res = await this.rpc().probePeerRoutes(
      create(ProbePeerRoutesRequestSchema, {
        meta: this.cmdMeta(clean),
        machineId,
        reconnect,
      }),
      { headers: this.nodeHeaders(clean) }
    )
    this.applySnapshot(clean, res.snapshot)
    return res.reconnectRequested
  }

  setIsolation = async (
    machineId: string,
    isolated: boolean,
    nodeId = "local"
  ): Promise<void> => {
    const clean = this.normNode(nodeId)
    const res = await this.rpc().setMachineIsolation(
      create(SetMachineIsolationRequestSchema, {
        meta: this.cmdMeta(clean),
        machineId,
        isolated,
      }),
      { headers: this.nodeHeaders(clean) }
    )
    this.applySnapshot(clean, res.snapshot)
  }

  removePeer = async (machineId: string, nodeId = "local"): Promise<void> => {
    const clean = this.normNode(nodeId)
    const res = await this.rpc().removePeerMachine(
      create(RemovePeerMachineRequestSchema, {
        meta: this.cmdMeta(clean),
        machineId,
      }),
      { headers: this.nodeHeaders(clean) }
    )
    this.applySnapshot(clean, res.snapshot)
  }

  requestDirectionalAccess = async (
    params: {
      targetNodeId?: string
      targetName?: string
      targetSpki?: string
      targetEndpoint: string
      viaHopNodeId?: string
    },
    nodeId = "local"
  ): Promise<void> => {
    const clean = this.normNode(nodeId)
    const res = await this.rpc().requestDirectionalAccess(
      create(RequestDirectionalAccessRequestSchema, {
        meta: this.cmdMeta(clean),
        targetNodeId: params.targetNodeId ?? "",
        targetName: params.targetName ?? "",
        targetSpki: params.targetSpki ?? "",
        targetEndpoint: params.targetEndpoint,
        viaHopNodeId: params.viaHopNodeId ?? "",
      }),
      { headers: this.nodeHeaders(clean) }
    )
    this.applySnapshot(clean, res.snapshot)
    if (!res.ok) {
      throw new Error(res.errorMessage || "RequestDirectionalAccess failed")
    }
  }

  decideInboundAccess = async (
    params: {
      requestId: string
      fromNodeId: string
      allow: boolean
      allowTransit: boolean
    },
    nodeId = "local"
  ): Promise<void> => {
    const clean = this.normNode(nodeId)
    const res = await this.rpc().decideInboundAccess(
      create(DecideInboundAccessRequestSchema, {
        meta: this.cmdMeta(clean),
        requestId: params.requestId,
        fromNodeId: params.fromNodeId,
        allow: params.allow,
        allowTransit: params.allowTransit,
      }),
      { headers: this.nodeHeaders(clean) }
    )
    this.applySnapshot(clean, res.snapshot)
    if (!res.ok) {
      throw new Error(res.errorMessage || "DecideInboundAccess failed")
    }
  }

  revokeDirectionalAccess = async (
    peerNodeId: string,
    direction: "outbound" | "inbound" | "transit" | "all",
    transitId = "",
    nodeId = "local"
  ): Promise<void> => {
    const clean = this.normNode(nodeId)
    const res = await this.rpc().revokeDirectionalAccess(
      create(RevokeDirectionalAccessRequestSchema, {
        meta: this.cmdMeta(clean),
        peerNodeId,
        direction,
        transitId,
      }),
      { headers: this.nodeHeaders(clean) }
    )
    this.applySnapshot(clean, res.snapshot)
  }
}

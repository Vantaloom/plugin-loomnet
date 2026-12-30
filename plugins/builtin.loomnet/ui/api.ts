import * as React from "react"
import {
  type HostEnvironmentSnapshot,
  type LoomCandidateRoute,
  type LoomNetSnapshot,
  type LoomTrafficStats,
  LoomTransportKind,
} from "@vantaloom/contracts"
import { useManagedPlugins, useWorkbench } from "@vantaloom/workbench-kernel"
import { getLocale, t } from "@vantaloom/plugin-sdk/shared/i18n"
import { MESSAGES, NS } from "./i18n"

export const LOOMNET_SERVICE = "loomnet"

export type LoomTransport = "local" | "lan" | "p2p" | "public" | "direct" | "mesh" | "relay" | "offline"

export interface LoomMachine {
  id: string
  canonicalId?: string
  name: string
  role: string
  os: string
  isSelf: boolean
  online: boolean
  isolated?: boolean
  transport: LoomTransport
  statusText: string
  latencyMs?: number
  spkiFingerprint?: string
  endpoints?: readonly string[]
  routePreference?: string
  activeRouteId?: string
  hopCount?: number
  activePathNames?: readonly string[]
  candidateRoutes?: readonly LoomCandidateRoute[]
  natSummary?: string
  traffic?: LoomTrafficStats
}

export interface LoomHubLink {
  loggedIn: boolean
  connected: boolean
  overlay: boolean
  lastCheckedAt: string
  lastError?: string
}

export interface LoomnetService {
  subscribe(listener: () => void): () => void
  machines(): readonly LoomMachine[]
  machine(id: string): LoomMachine | undefined
  hub(): LoomHubLink
  fleetTraffic(): LoomTrafficStats | null
  live(): boolean
  snapshot(nodeId?: string): LoomNetSnapshot | null
  hostEnvironment(nodeId: string, signal: AbortSignal): Promise<HostEnvironmentSnapshot | undefined>
  refresh(nodeId?: string): Promise<void>
  updateSelfProfile(name: string, role?: string, nodeId?: string): Promise<void>
  generatePairingTicket(advertiseAddr?: string, nodeId?: string): Promise<string>
  connectPeerTicket(ticket: string, customName?: string, nodeId?: string): Promise<void>
  setRoutePreference(machineId: string, preference: string, nodeId?: string): Promise<void>
  probeRoutes(machineId?: string, nodeId?: string): Promise<void>
  reconnect(machineId: string, nodeId: string): Promise<boolean>
  setIsolation(machineId: string, isolated: boolean, nodeId?: string): Promise<void>
  removePeer(machineId: string, nodeId?: string): Promise<void>
  requestDirectionalAccess(
    params: {
      targetNodeId?: string
      targetName?: string
      targetSpki?: string
      targetEndpoint: string
      viaHopNodeId?: string
    },
    nodeId?: string
  ): Promise<void>
  decideInboundAccess(
    params: {
      requestId: string
      fromNodeId: string
      allow: boolean
      allowTransit: boolean
    },
    nodeId?: string
  ): Promise<void>
  revokeDirectionalAccess(
    peerNodeId: string,
    direction: "outbound" | "inbound" | "transit" | "all",
    transitId?: string,
    nodeId?: string
  ): Promise<void>
}

declare module "cordis" {
  interface Context {
    loomnet: LoomnetService
  }
}

function resolveLoomnetText(key: keyof typeof MESSAGES.zh): string {
  const translated = t(NS, key)
  if (translated !== key) return translated
  return getLocale() === "en" ? MESSAGES.en[key] : MESSAGES.zh[key]
}

export const SELF_ONLY: readonly LoomMachine[] = Object.freeze([
  {
    id: "local",
    get name() {
      return resolveLoomnetText("device.local")
    },
    role: "",
    os: "",
    isSelf: true,
    online: true,
    transport: "local" as const,
    get statusText() {
      return resolveLoomnetText("device.local")
    },
  },
])

const subscribeNothing = () => () => {}

export function useLoomnet(): LoomnetService | undefined {
  const ctx = useWorkbench()
  const plugins = useManagedPlugins()
  return React.useMemo(
    () => ctx.get(LOOMNET_SERVICE) as LoomnetService | undefined,
    [ctx, plugins]
  )
}

export function useLoomnetValue<T>(select: (service: LoomnetService) => T, fallback: T): T {
  const service = useLoomnet()
  const subscribe = React.useCallback(
    (listener: () => void) => (service ? service.subscribe(listener) : subscribeNothing()),
    [service]
  )
  const get = React.useCallback(() => (service ? select(service) : fallback), [select, service, fallback])
  return React.useSyncExternalStore(subscribe, get, get)
}

const selectMachines = (service: LoomnetService) => service.machines()

export function useMachines(): readonly LoomMachine[] {
  return useLoomnetValue(selectMachines, SELF_ONLY)
}

export function mapProtoTransport(k: LoomTransportKind): LoomTransport {
  switch (k) {
    case LoomTransportKind.LOCAL:
      return "local"
    case LoomTransportKind.LAN:
      return "lan"
    case LoomTransportKind.PUBLIC:
      return "public"
    case LoomTransportKind.P2P:
      return "p2p"
    case LoomTransportKind.DIRECT:
      return "direct"
    case LoomTransportKind.MESH:
      return "mesh"
    case LoomTransportKind.RELAY:
      return "relay"
    default:
      return "offline"
  }
}

export function machineDotClass(machine: Pick<LoomMachine, "online" | "transport">): string {
  if (!machine.online) return "bg-muted-foreground/40"
  if (
    machine.transport === "local" ||
    machine.transport === "lan" ||
    machine.transport === "p2p" ||
    machine.transport === "public" ||
    machine.transport === "direct"
  ) {
    return "bg-success"
  }
  return "bg-info"
}

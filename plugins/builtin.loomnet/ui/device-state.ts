import type { LoomDirectionalEdge, LoomMachineNode } from "@vantaloom/contracts"

import { parseReason, type Reason } from "../../../ui/reason"

/** 一台电脑现在怎么样。没有连上又没有原因，就是还在试。 */
export type DeviceState =
  | { kind: "connected" }
  | { kind: "connecting" }
  | { kind: "isolated" }
  | { kind: "waiting"; why: Reason }
  | { kind: "failed"; why: Reason }

type Edge = Pick<LoomDirectionalEdge, "connected" | "lastError">

/** 只有对方连过来的线时，本机不能反过来用它，但两台电脑是连着的。 */
export function linkedFrom<E extends Pick<LoomDirectionalEdge, "fromNodeId" | "connected">>(
  machine: { id: string; online: boolean },
  inboundEdges: readonly E[]
): E | undefined {
  return machine.online ? undefined : inboundEdges.find((e) => e.fromNodeId === machine.id && e.connected)
}

/** 本机主动连过去的那条线说了算，没有这条线时才看对方连过来的。 */
export function deviceState(
  peer: Pick<LoomMachineNode, "online" | "isolated">,
  outbound: Edge | undefined,
  inbound: Edge | undefined
): DeviceState {
  if (peer.isolated) return { kind: "isolated" }
  const edge = outbound ?? inbound
  if (edge ? edge.connected : peer.online) return { kind: "connected" }
  const why = parseReason(edge?.lastError)
  if (!why) return { kind: "connecting" }
  return { kind: why.code === "auth-pending" ? "waiting" : "failed", why }
}

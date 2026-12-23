import type { PublicControlResponse } from "@vantaloom/contracts"

import { parseReason, type Reason, uncoded } from "../../../ui/reason"

/** 这台电脑的入口现在怎么样。hub 是和 Hub 之间的问题，检测结果里由「Hub」那一行说。 */
export type EntryState =
  | { kind: "closed" }
  | { kind: "checking" }
  | { kind: "open" }
  | { kind: "port"; why: Reason; suggest: number }
  | { kind: "unreachable"; why: Reason }
  | { kind: "hub"; why: Reason }
  | { kind: "failed"; why: Reason }

export type EntryStatus = Pick<PublicControlResponse, "issue" | "listening" | "verified">

export function entryState(status: EntryStatus): EntryState {
  if (status.issue) {
    const why = parseReason(status.issue) ?? uncoded(status.issue)
    if (why.code === "port-in-use" || why.code === "port-denied") {
      return { kind: "port", why, suggest: Number(why.params.suggest) || 0 }
    }
    if (why.code === "public-port-closed" || why.code === "entry-blocked") return { kind: "unreachable", why }
    const hub = why.code === "signed-out" || why.code === "hub-unreachable" || why.code.startsWith("proxy-")
    return { kind: hub ? "hub" : "failed", why }
  }
  if (!status.listening) return { kind: "closed" }
  return { kind: status.verified > 0n ? "open" : "checking" }
}

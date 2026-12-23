import { NatBehaviorClass } from "@vantaloom/contracts"

import type { CheckTone } from "../../../ui/transport-panels"

export interface PunchOutlook {
  kind: "off" | "checking" | "blocked" | "unsure" | "yes"
  tone: CheckTone
}

/** 这个网络能不能直接打洞。hard symmetric 要看对方的网络，单看这边说不准。 */
export function punchOutlook(enabled: boolean, behavior: NatBehaviorClass): PunchOutlook {
  if (!enabled) return { kind: "off", tone: "muted" }
  switch (behavior) {
    case NatBehaviorClass.UNSPECIFIED:
      return { kind: "checking", tone: "muted" }
    case NatBehaviorClass.UDP_BLOCKED:
      return { kind: "blocked", tone: "warn" }
    case NatBehaviorClass.HARD_SYMMETRIC:
      return { kind: "unsure", tone: "warn" }
    default:
      return { kind: "yes", tone: "ok" }
  }
}

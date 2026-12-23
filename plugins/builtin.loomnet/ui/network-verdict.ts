import type { LoomHubStatus } from "@vantaloom/contracts"

import { parseReason, type Reason } from "../../../ui/reason"
import type { LoomnetCheck } from "../../../ui/transport-panels"

export type HubState =
  | { kind: "checking" }
  | { kind: "connected" }
  | { kind: "signed-out" }
  | { kind: "connecting" }
  | { kind: "failed"; why: Reason }

export function hubState(hub: Pick<LoomHubStatus, "connected" | "lastError"> | undefined): HubState {
  if (!hub) return { kind: "checking" }
  if (hub.connected) return { kind: "connected" }
  const why = parseReason(hub.lastError)
  if (!why) return { kind: "connecting" } // 刚启动，还不知道登录没有
  return why.code === "signed-out" ? { kind: "signed-out" } : { kind: "failed", why }
}

/** 代理的问题要去代理设置里改。 */
export const isProxyProblem = (why: Reason) => why.code.startsWith("proxy-")

/** 有几项都给了结论时先说还没解决的那一项，按钮跟着结论走。 */
export function leadingCheck(checks: readonly LoomnetCheck[]): LoomnetCheck | undefined {
  const told = checks.filter((c) => c.conclusion)
  return told.find((c) => c.tone !== "ok") ?? told[0]
}

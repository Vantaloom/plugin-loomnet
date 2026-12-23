import * as React from "react"
import { create } from "@bufbuild/protobuf"
import {
  GetP2pSnapshotRequestSchema,
  LoomNetP2pService,
  NatBehaviorClass,
  NodeTargetSchema,
  type P2pSnapshot,
} from "@vantaloom/contracts"
import { useWorkbench } from "@vantaloom/workbench-kernel"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { problemText } from "../../../ui/reason"
import type { LoomnetCheckEntry } from "../../../ui/transport-panels"
import { NS } from "./i18n"
import { punchOutlook } from "./punch-outlook"

const REFRESH_MS = 5000

/** 「直接打洞」那一行。 */
const usePunchCheck: LoomnetCheckEntry["useCheck"] = ({ targetNodeId }) => {
  const ctx = useWorkbench()
  const t = useT(NS)
  const [snap, setSnap] = React.useState<P2pSnapshot>()
  const [error, setError] = React.useState("")

  const pull = React.useCallback(async () => {
    try {
      const res = await ctx.backend.transport.client(LoomNetP2pService).getP2pSnapshot(
        create(GetP2pSnapshotRequestSchema, { target: create(NodeTargetSchema, { nodeId: targetNodeId }) }),
        { headers: targetNodeId === "local" ? undefined : { "X-Vantaloom-Node-Id": targetNodeId } }
      )
      setSnap(res.snapshot)
      setError("")
    } catch (err) {
      setError(problemText(err instanceof Error ? err.message : String(err)))
    }
  }, [ctx, targetNodeId])

  React.useEffect(() => {
    void pull()
    const timer = window.setInterval(() => void pull(), REFRESH_MS)
    return () => window.clearInterval(timer)
  }, [pull])

  if (error) return { tone: "muted", tag: t("outlook.unknown"), detail: error, recheck: pull }
  const nat = snap?.natProfile
  const outlook = punchOutlook(snap?.config?.enabled ?? true, nat?.behavior ?? NatBehaviorClass.UNSPECIFIED)
  return {
    tone: outlook.tone,
    tag: t(`outlook.${outlook.kind}`),
    detail: nat?.behaviorLabel ? [nat.behaviorLabel, nat.mappedIpv4 && `${nat.mappedIpv4}:${nat.mappedPort}`].filter(Boolean).join(" · ") : undefined,
    recheck: pull,
  }
}

export const PUNCH_CHECK: Pick<LoomnetCheckEntry, "id" | "order" | "useCheck"> = { id: "p2p", order: 30, useCheck: usePunchCheck }

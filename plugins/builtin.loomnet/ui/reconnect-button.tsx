import * as React from "react"
import { LoomEdgeAuthState, type LoomDirectionalEdge, type LoomMachineNode } from "@vantaloom/contracts"
import { Button } from "@vantaloom/ui/components/button"
import { toast } from "@vantaloom/ui/components/sonner"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { problemText } from "../../../ui/reason"
import { useLoomnet } from "./api"
import { NS } from "./i18n"

export function ReconnectButton({ peer, edge, targetNodeId }: {
  peer?: LoomMachineNode
  edge?: LoomDirectionalEdge
  targetNodeId: string
}) {
  const svc = useLoomnet()
  const _t = useT(NS)
  const [busy, setBusy] = React.useState(false)
  if (!svc || !peer || peer.isolated || edge?.authState !== LoomEdgeAuthState.GRANTED || edge.connected) return null

  const retry = async () => {
    setBusy(true)
    try {
      if (await svc.reconnect(peer.id, targetNodeId)) toast.success(_t("device.requested"))
      else toast.error(_t("device.unsupported"))
    } catch (err) {
      toast.error(_t("toast.error", { error: problemText(err instanceof Error ? err.message : String(err)) }))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Button type="button" size="xs" variant="outline" disabled={busy} onClick={() => void retry()}>
      {_t("device.reconnect")}
    </Button>
  )
}

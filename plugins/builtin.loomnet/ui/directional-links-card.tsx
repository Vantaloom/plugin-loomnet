import * as React from "react"
import {
  LoomEdgeAuthState,
  type LoomDirectionalEdge,
  type LoomTransitHopRecord,
} from "@vantaloom/contracts"
import {
  ArrowRightIcon,
  GitBranchIcon,
  SendIcon,
  UnplugIcon,
} from "lucide-react"

import { Badge } from "@vantaloom/ui/components/badge"
import { Button } from "@vantaloom/ui/components/button"
import { Input } from "@vantaloom/ui/components/input"
import { toast } from "@vantaloom/ui/components/sonner"
import { cn } from "@vantaloom/ui/lib/utils"

import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { openTutorial, parseReason, problemText } from "../../../ui/reason"
import { useLoomnet, useLoomnetValue } from "./api"
import { NS } from "./i18n"
import { ReconnectButton } from "./reconnect-button"
import { formatTrafficRate, toSafeNumber } from "./traffic-format"

type LinkTab = "outbound" | "inbound" | "transit"

export function DirectionalLinksCard({ targetNodeId }: { targetNodeId: string }) {
  const _t = useT(NS)
  const svc = useLoomnet()
  const selectSnap = React.useCallback(
    (s: NonNullable<typeof svc>) => s.snapshot(targetNodeId),
    [targetNodeId]
  )
  const snap = useLoomnetValue(selectSnap, null)

  const [tab, setTab] = React.useState<LinkTab>("outbound")
  const [endpointInput, setEndpointInput] = React.useState("")
  const [spkiInput, setSpkiInput] = React.useState("")
  const [requesting, setRequesting] = React.useState(false)

  const outbound = snap?.outboundEdges ?? []
  const inbound = snap?.inboundEdges ?? []
  const transits = snap?.transitHops ?? []
  const hubJumpName = snap?.hubJumpHostNodeName || ""

  const handleRequestAccess = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!svc || !endpointInput.trim() || requesting) return
    setRequesting(true)
    try {
      await svc.requestDirectionalAccess(
        {
          targetEndpoint: endpointInput.trim(),
          targetSpki: spkiInput.trim(),
        },
        targetNodeId
      )
      setEndpointInput("")
      setSpkiInput("")
      toast.success(_t("dir.reqSentToast"))
    } catch (err) {
      toast.error(_t("toast.error", { error: problemText(err instanceof Error ? err.message : String(err)) }))
    } finally {
      setRequesting(false)
    }
  }

  const handleRevoke = async (
    peerId: string,
    direction: "outbound" | "inbound" | "transit",
    transitId?: string
  ) => {
    if (!svc) return
    try {
      await svc.revokeDirectionalAccess(peerId, direction, transitId, targetNodeId)
      toast.success(_t("dir.revokedToast"))
    } catch (err) {
      toast.error(_t("toast.error", { error: problemText(err instanceof Error ? err.message : String(err)) }))
    }
  }

  const renderEdgeBadge = (edge: LoomDirectionalEdge) => {
    if (edge.authState === LoomEdgeAuthState.PENDING) {
      return (
        <Badge variant="secondary" className="border-dashed">
          {_t("dir.statePending")}
        </Badge>
      )
    }
    if (edge.authState === LoomEdgeAuthState.DENIED) {
      return <Badge variant="destructive">{_t("dir.stateDenied")}</Badge>
    }
    if (edge.connected) {
      return <Badge variant="default">{_t("dir.stateGrantedOnline")}</Badge>
    }
    return (
      <Badge variant="outline" className="border-dashed border-destructive/60 text-destructive">
        {_t("dir.stateGrantedOffline")}
      </Badge>
    )
  }

  const renderEdgeRow = (edge: LoomDirectionalEdge, mode: "outbound" | "inbound") => {
    const peerId = mode === "outbound" ? edge.toNodeId : edge.fromNodeId
    const reason = parseReason(edge.lastError)
    const hub = snap?.hub?.hubEndpoint
    const txRate = formatTrafficRate(edge.traffic?.txBytesPerSec)
    const rxRate = formatTrafficRate(edge.traffic?.rxBytesPerSec)
    const handshakeTime =
      toSafeNumber(edge.lastHandshakeUnixMs) > 0
        ? new Date(toSafeNumber(edge.lastHandshakeUnixMs)).toLocaleTimeString()
        : ""
    const viaText =
      edge.viaHopNodeNames.length > 0
        ? _t("dir.viaHop", { names: edge.viaHopNodeNames.join(" / ") })
        : ""
    return (
      <div
        key={edge.edgeId}
        className="flex min-h-12 flex-wrap items-center justify-between gap-3 border-b border-border px-4 py-2.5 last:border-b-0"
      >
        <div className="flex min-w-0 flex-1 items-center gap-2">
          <span className="truncate text-body font-medium text-foreground">
            {edge.fromNodeName || edge.fromNodeId}
          </span>
          <ArrowRightIcon className="size-3.5 shrink-0 text-muted-foreground" />
          <span className="truncate text-body font-medium text-foreground">
            {edge.toNodeName || edge.toNodeId}
          </span>
          {viaText ? (
            <span className="inline-flex shrink-0 items-center gap-1 rounded-md border border-border/70 bg-muted/60 px-1.5 py-0.5 text-micro text-muted-foreground">
              <GitBranchIcon className="size-3" />
              {viaText}
            </span>
          ) : null}
          {edge.rttMs > 0 ? (
            <span className="shrink-0 font-mono text-micro text-muted-foreground">
              {edge.rttMs} ms
            </span>
          ) : null}
          <span className="shrink-0 font-mono text-micro text-muted-foreground">
            {_t("dir.realtimeRate", { tx: txRate, rx: rxRate })}
          </span>
          {handshakeTime ? (
            <span className="shrink-0 font-mono text-micro text-muted-foreground">
              {_t("dir.lastHandshake", { time: handshakeTime })}
            </span>
          ) : null}
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {renderEdgeBadge(edge)}
          <ReconnectButton peer={snap?.machines.find((m) => m.id === peerId)} edge={edge} targetNodeId={targetNodeId} />
          <Button
            type="button"
            variant="outline"
            size="xs"
            disabled={targetNodeId !== "local"}
            onClick={() => void handleRevoke(peerId, mode)}
          >
            <UnplugIcon className="size-3.5" />
            {mode === "outbound" ? _t("dir.closeOutbound") : _t("dir.revokeInbound")}
          </Button>
        </div>
        {edge.lastError && !edge.connected && <div role="alert" className="flex w-full flex-wrap items-center gap-2 rounded-lg border border-warning/35 bg-warning/5 p-3 text-label">
          <div className="min-w-0 flex-1 space-y-1">
            <p className="font-medium">{reason ? problemText(edge.lastError) : _t("dir.unknown")}</p>
            <p className="text-muted-foreground">{_t("dir.check")}</p>
          </div>
          {hub && <Button type="button" variant="outline" size="xs" onClick={() => openTutorial(hub, reason?.code ?? "")}>{_t("device.solve")}</Button>}
        </div>}
      </div>
    )
  }

  const renderTransitRow = (item: LoomTransitHopRecord) => (
    <div
      key={item.transitId}
      className="flex min-h-12 items-center justify-between gap-3 border-b border-border px-4 py-2.5 last:border-b-0"
    >
      <div className="flex min-w-0 flex-1 items-center gap-2">
        <span className="truncate text-body text-foreground">
          {item.sourceNodeName || item.sourceNodeId}
        </span>
        <ArrowRightIcon className="size-3.5 shrink-0 text-muted-foreground" />
        <span className="rounded-md border border-border bg-muted/70 px-1.5 py-0.5 text-caption font-medium text-foreground">
          {item.bridgeNodeName || item.bridgeNodeId}
        </span>
        <ArrowRightIcon className="size-3.5 shrink-0 text-muted-foreground" />
        <span className="truncate text-body text-foreground">
          {item.targetNodeName || item.targetNodeId}
        </span>
        <Badge variant="secondary">
          {item.isSelfBridge ? _t("dir.selfBridgeTag") : _t("dir.peerBridgeTag")}
        </Badge>
      </div>
      <div className="flex shrink-0 items-center gap-2">
        {item.rttMs > 0 ? (
          <span className="font-mono text-micro text-muted-foreground">{item.rttMs} ms</span>
        ) : null}
        <Button
          type="button"
          variant="outline"
          size="xs"
          disabled={targetNodeId !== "local"}
          onClick={() =>
            void handleRevoke(item.isSelfBridge ? item.sourceNodeId : item.targetNodeId, "transit", item.transitId)
          }
        >
          <UnplugIcon className="size-3.5" />
          {_t("dir.closeTransit")}
        </Button>
      </div>
    </div>
  )

  return (
    <section className="overflow-hidden rounded-xl border border-border">
      <div className="flex min-h-11 flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-1.5">
        <div className="flex items-center gap-2">
          <h3 className="text-body font-semibold text-foreground">{_t("dir.cardTitle")}</h3>
          {hubJumpName ? (
            <Badge variant="secondary">{_t("dir.hubJumpBadge", { name: hubJumpName })}</Badge>
          ) : null}
        </div>
        <div className="inline-flex items-center rounded-lg border border-border bg-muted/50 p-0.5">
          {(
            [
              ["outbound", _t("dir.tabOutbound"), outbound.length],
              ["inbound", _t("dir.tabInbound"), inbound.length],
              ["transit", _t("dir.tabTransit"), transits.length],
            ] as const
          ).map(([key, label, count]) => (
            <button
              key={key}
              type="button"
              onClick={() => setTab(key)}
              className={cn(
                "flex h-7 items-center gap-1.5 rounded-md px-2.5 text-label transition-colors",
                tab === key
                  ? "bg-background font-medium text-foreground shadow-xs"
                  : "text-muted-foreground hover:text-foreground"
              )}
            >
              <span>{label}</span>
              <span className="font-mono text-micro opacity-75">{count}</span>
            </button>
          ))}
        </div>
      </div>

      {tab === "outbound" ? (
        <>
          {targetNodeId === "local" && <form
            onSubmit={handleRequestAccess}
            className="flex flex-wrap items-center gap-2 border-b border-border bg-muted/20 px-4 py-2.5"
          >
            <Input
              value={endpointInput}
              onChange={(e) => setEndpointInput(e.target.value)}
              placeholder={_t("dir.reqEndpointPlaceholder")}
              className="h-8 min-w-44 flex-1 font-mono text-label"
            />
            <Input
              value={spkiInput}
              onChange={(e) => setSpkiInput(e.target.value)}
              placeholder={_t("dir.reqSpkiPlaceholder")}
              className="h-8 w-52 font-mono text-label"
            />
            <Button
              type="submit"
              size="sm"
              disabled={!endpointInput.trim() || requesting}
            >
              <SendIcon className="size-3.5" />
              {requesting ? _t("dir.reqSubmitting") : _t("dir.reqSubmit")}
            </Button>
          </form>}
          {outbound.length === 0 ? (
            <div className="flex min-h-12 items-center justify-center px-4 text-body text-muted-foreground">
              {_t("dir.emptyOutbound")}
            </div>
          ) : (
            outbound.map((edge) => renderEdgeRow(edge, "outbound"))
          )}
        </>
      ) : tab === "inbound" ? (
        inbound.length === 0 ? (
          <div className="flex min-h-12 items-center justify-center px-4 text-body text-muted-foreground">
            {_t("dir.emptyInbound")}
          </div>
        ) : (
          inbound.map((edge) => renderEdgeRow(edge, "inbound"))
        )
      ) : transits.length === 0 ? (
        <div className="flex min-h-12 items-center justify-center px-4 text-body text-muted-foreground">
          {_t("dir.emptyTransit")}
        </div>
      ) : (
        transits.map(renderTransitRow)
      )}
    </section>
  )
}

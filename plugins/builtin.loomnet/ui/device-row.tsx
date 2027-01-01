import * as React from "react"
import { ChevronRightIcon, ShieldAlertIcon, Trash2Icon } from "lucide-react"
import type { LoomDirectionalEdge, LoomMachineNode, LoomNetSnapshot } from "@vantaloom/contracts"

import { Button } from "@vantaloom/ui/components/button"
import { OptionSelect } from "@vantaloom/ui/components/option-select"
import { cn } from "@vantaloom/ui/lib/utils"

import { Hint } from "@vantaloom/plugin-sdk/shared/hint"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { openTutorial, reasonText } from "../../../ui/reason"
import { type CheckTone, StatusTag } from "../../../ui/transport-panels"
import { mapProtoTransport } from "./api"
import { deviceState, type DeviceState } from "./device-state"
import { NS } from "./i18n"
import { ReconnectButton } from "./reconnect-button"
import { ConnectionDiagnostics } from "./connection-diagnostics"
import { transportText } from "./transport-text"
import {
  formatTrafficBytes,
  formatTrafficRate,
  toSafeNumber,
} from "./traffic-format"

const STATE_TAG: Record<Exclude<DeviceState["kind"], "failed">, { tone: CheckTone; text: string }> = {
  connected: { tone: "ok", text: "device.connected" },
  connecting: { tone: "muted", text: "device.connecting" },
  waiting: { tone: "muted", text: "device.waiting" },
  isolated: { tone: "warn", text: "device.isolated" },
}

export function DeviceRow({
  snapshot,
  targetNodeId,
  peer,
  outbound,
  inbound,
  hubEndpoint,
  allPeers,
  expanded,
  onToggleExpand,
  onChangePref,
  onToggleIsolate,
  onRemove,
}: {
  targetNodeId: string
  snapshot: LoomNetSnapshot | null
  peer: LoomMachineNode
  outbound: LoomDirectionalEdge | undefined
  inbound: LoomDirectionalEdge | undefined
  hubEndpoint: string
  allPeers: readonly LoomMachineNode[]
  expanded: boolean
  onToggleExpand: () => void
  onChangePref: (pref: string) => Promise<void>
  onToggleIsolate: () => Promise<void>
  onRemove: () => Promise<void>
}) {
  const _t = useT(NS)
  const routeOptions = React.useMemo(() => {
    const base = [
      { value: "auto", label: _t("fleet.routeAuto") },
      { value: "lan", label: _t("fleet.routeLan") },
      { value: "public", label: _t("fleet.routePublic") },
      { value: "p2p", label: _t("fleet.routeP2p") },
      { value: "direct", label: _t("fleet.routeDirect") },
    ]
    for (const bridge of allPeers) {
      if (bridge.id !== peer.id && bridge.online) {
        base.push({
          value: `via:${bridge.id}`,
          label: _t("fleet.routeVia", { name: bridge.name }),
        })
      }
    }
    return base
  }, [_t, allPeers, peer.id])

  const state = deviceState(peer, outbound, inbound)
  // 对方经公网入口连进来的线本机不能反过来用，这时只有那条线知道是怎么连上的。
  const link = peer.online ? peer : inbound
  const rtt = peer.online ? peer.latencyMs : (inbound?.rttMs ?? 0)
  const why = state.kind === "failed" || state.kind === "waiting" ? state.why : null
  const line = why
    ? reasonText(why)
    : state.kind === "connected"
      ? [link ? transportText(_t, mapProtoTransport(link.transport), peer.activePathNames) : "", rtt > 0 ? `${rtt} ms` : ""].filter(Boolean).join(_t("device.separator"))
      : ""

  return (
    <div className="flex flex-col border-b border-border last:border-b-0">
      <div className="flex min-h-14 items-center justify-between gap-3 px-4 py-2">
        <div className="flex min-w-0 flex-1 items-center gap-2">
          <Hint label={_t("check.details")} side="top">
            <button
              type="button"
              aria-expanded={expanded}
              aria-label={`${peer.name} ${_t("check.details")}`}
              onClick={onToggleExpand}
              className="vtl-press -ml-1 grid size-6 shrink-0 place-items-center rounded text-muted-foreground hover:bg-foreground/[0.06] hover:text-foreground"
            >
              <ChevronRightIcon className="vtl-disclosure size-3.5" data-open={expanded} />
            </button>
          </Hint>
          <div className="min-w-0 flex-1">
            <div className="truncate text-body font-medium text-foreground">{peer.name}</div>
            {line ? (
              <div className={cn("text-label text-muted-foreground tabular-nums", state.kind === "failed" ? "break-words" : "truncate")}>
                {line}
              </div>
            ) : null}
          </div>
        </div>
        <ReconnectButton peer={peer} edge={outbound ?? inbound} targetNodeId={targetNodeId} />
        {state.kind !== "failed" ? (
          <StatusTag tone={STATE_TAG[state.kind].tone}>{_t(STATE_TAG[state.kind].text)}</StatusTag>
        ) : hubEndpoint && state.why.code !== "signed-out" ? (
          <Button type="button" variant="outline" size="sm" onClick={() => openTutorial(hubEndpoint, state.why.code)}>
            {_t("device.solve")}
          </Button>
        ) : (
          <StatusTag tone="muted">{_t("device.offline")}</StatusTag>
        )}
      </div>

      {expanded ? (
        <div className="flex flex-col gap-2 border-t border-border bg-foreground/[0.015] px-4 py-2.5 text-label">
          {targetNodeId === "local" && <div className="flex items-center justify-between gap-3">
            <OptionSelect
              size="sm"
              className="w-52"
              aria-label={_t("fleet.routeLabel")}
              value={peer.routePreference || "auto"}
              onValueChange={(v) => void onChangePref(v)}
              options={routeOptions}
            />
            <div className="flex items-center gap-1.5">
              <Button type="button" variant="outline" size="xs" onClick={() => void onToggleIsolate()}>
                <ShieldAlertIcon />
                {peer.isolated ? _t("fleet.unisolate") : _t("fleet.isolate")}
              </Button>
              <Button type="button" variant="outline" size="xs" onClick={() => void onRemove()}>
                <Trash2Icon />
                {_t("fleet.remove")}
              </Button>
            </div>
          </div>}
          {snapshot && <ConnectionDiagnostics snapshot={snapshot} peer={peer} targetNodeId={targetNodeId} />}
          {why?.detail ? <div className="font-mono text-caption break-words text-muted-foreground">{why.detail}</div> : null}
          <div className="truncate font-mono text-caption text-muted-foreground">
            {[peer.id, peer.os, peer.spkiFingerprint ? `${peer.spkiFingerprint.slice(0, 16)}…` : ""].filter(Boolean).join(" · ")}
          </div>
          <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 border-t border-border/60 pt-2 font-mono text-caption text-muted-foreground tabular-nums">
            <span>
              {_t("fleet.trafficRates", {
                tx: formatTrafficRate(peer.traffic?.txBytesPerSec),
                rx: formatTrafficRate(peer.traffic?.rxBytesPerSec),
              })}
            </span>
            <span>
              {_t("fleet.trafficTotals", {
                tx: formatTrafficBytes(peer.traffic?.txBytes),
                rx: formatTrafficBytes(peer.traffic?.rxBytes),
              })}
              {" · "}
              {_t("fleet.trafficStreams", { active: String(peer.traffic?.activeStreams ?? 0) })}
              {toSafeNumber(peer.traffic?.errorCount) > 0
                ? ` · ${_t("fleet.trafficErrors", {
                    count: String(toSafeNumber(peer.traffic?.errorCount)),
                  })}`
                : ""}
            </span>
          </div>
          {peer.candidateRoutes.map((r) => {
            const routeBytes =
              toSafeNumber(r.traffic?.txBytes) + toSafeNumber(r.traffic?.rxBytes)
            return (
              <div key={r.routeId} className="flex items-center justify-between gap-3">
                <div className="flex min-w-0 items-center gap-2">
                  <span
                    className={cn(
                      "size-1.5 shrink-0 rounded-full",
                      r.reachable ? "bg-success" : "bg-muted-foreground/40"
                    )}
                  />
                  <span className="font-mono text-foreground">{r.routeId}</span>
                  {r.hopNodeNames.length >= 2 ? (
                    <span className="truncate text-muted-foreground">
                      {r.hopNodeNames.join(" / ")}
                    </span>
                  ) : null}
                </div>
                <div className="flex shrink-0 items-center gap-3 font-mono text-muted-foreground tabular-nums">
                  {routeBytes > 0 ? <span>{formatTrafficBytes(routeBytes)}</span> : null}
                  {r.reachable ? (
                    <>
                      {r.ewmaRttMs > 0 ? <span className="text-foreground">{r.ewmaRttMs} ms</span> : null}
                      <span>{_t("fleet.score", { score: r.effectiveScore.toFixed(1) })}</span>
                    </>
                  ) : (
                    <span>{_t("check.unreachable")}</span>
                  )}
                </div>
              </div>
            )
          })}
        </div>
      ) : null}
    </div>
  )
}

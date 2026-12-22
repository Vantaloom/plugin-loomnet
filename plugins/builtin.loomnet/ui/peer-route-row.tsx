import * as React from "react"
import { ChevronRightIcon, ShieldAlertIcon, Trash2Icon } from "lucide-react"
import type { LoomMachineNode } from "@vantaloom/contracts"

import { OptionSelect } from "@vantaloom/ui/components/option-select"
import { cn } from "@vantaloom/ui/lib/utils"

import { Hint } from "@vantaloom/plugin-sdk/shared/hint"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { machineDotClass, mapProtoTransport } from "./api"
import { NS } from "./i18n"
import {
  formatTrafficBytes,
  formatTrafficRate,
  hasLiveTrafficRate,
  toSafeNumber,
} from "./traffic-format"

export function PeerRouteRow({
  peer,
  allPeers,
  expanded,
  onToggleExpand,
  onChangePref,
  onToggleIsolate,
  onRemove,
}: {
  peer: LoomMachineNode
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

  const trStr = peer.online ? mapProtoTransport(peer.transport) : "offline"

  return (
    <div className="flex flex-col border-b border-border last:border-b-0">
      <div className="flex min-h-12 items-center justify-between gap-3 px-4 py-2">
        <div className="flex min-w-0 flex-1 items-center gap-2.5">
          {peer.candidateRoutes.length > 0 ? (
            <Hint label={_t("fleet.routeDetailHint")} side="top">
              <button
                type="button"
                aria-expanded={expanded}
                aria-label={_t("fleet.routeDetailHint")}
                onClick={onToggleExpand}
                className="vtl-press grid size-6 shrink-0 place-items-center rounded text-muted-foreground hover:bg-foreground/[0.06] hover:text-foreground"
              >
                <ChevronRightIcon className="vtl-disclosure size-3.5" data-open={expanded} />
              </button>
            </Hint>
          ) : null}

          <span
            className={cn(
              "size-2 shrink-0 rounded-full",
              machineDotClass({ online: peer.online, transport: trStr })
            )}
          />

          <Hint
            label={_t("fleet.peerTechHint", {
              id: peer.id,
              os: peer.os || "—",
              spki: peer.spkiFingerprint ? `${peer.spkiFingerprint.slice(0, 16)}…` : "—",
            })}
            side="top"
          >
            <span className="truncate text-body font-medium text-foreground">{peer.name}</span>
          </Hint>

          <span className="shrink-0 rounded-md bg-foreground/[0.06] px-1.5 text-caption leading-5 text-muted-foreground tabular-nums">
            {peer.statusText}
            {peer.online && peer.latencyMs > 0 ? ` · ${peer.latencyMs}ms` : ""}
            {peer.online && hasLiveTrafficRate(peer.traffic)
              ? ` · ${formatTrafficRate(
                  toSafeNumber(peer.traffic?.txBytesPerSec) +
                    toSafeNumber(peer.traffic?.rxBytesPerSec)
                )}`
              : ""}
          </span>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          <OptionSelect
            size="sm"
            className="w-44"
            aria-label={_t("fleet.routeAuto")}
            value={peer.routePreference || "auto"}
            onValueChange={(v) => void onChangePref(v)}
            options={routeOptions}
          />

          <Hint label={peer.isolated ? _t("fleet.unisolate") : _t("fleet.isolate")} side="top">
            <button
              type="button"
              aria-label={peer.isolated ? _t("fleet.unisolate") : _t("fleet.isolate")}
              onClick={() => void onToggleIsolate()}
              className={cn(
                "vtl-press grid size-7 place-items-center rounded-md hover:bg-foreground/[0.07]",
                peer.isolated ? "text-warning-ink" : "text-muted-foreground hover:text-foreground"
              )}
            >
              <ShieldAlertIcon className="size-3.5" />
            </button>
          </Hint>

          <Hint label={_t("fleet.remove")} side="top">
            <button
              type="button"
              aria-label={_t("fleet.remove")}
              onClick={() => void onRemove()}
              className="vtl-press grid size-7 place-items-center rounded-md text-muted-foreground hover:bg-destructive/10 hover:text-destructive"
            >
              <Trash2Icon className="size-3.5" />
            </button>
          </Hint>
        </div>
      </div>

      {expanded && peer.candidateRoutes.length > 0 ? (
        <div className="flex flex-col gap-2 border-t border-border bg-foreground/[0.015] px-4 py-2.5 text-label">
          <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 border-b border-border/60 pb-2 font-mono text-caption text-muted-foreground tabular-nums">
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
                  <span className="text-foreground">{r.ewmaRttMs}ms</span>
                  <span>{_t("fleet.score", { score: r.effectiveScore.toFixed(1) })}</span>
                </div>
              </div>
            )
          })}
        </div>
      ) : null}
    </div>
  )
}

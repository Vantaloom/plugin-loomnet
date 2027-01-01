import * as React from "react"
import type { LoomNetSnapshot } from "@vantaloom/contracts"
import { NetworkIcon } from "lucide-react"
import { useContributions, useWorkbench } from "@vantaloom/workbench-kernel"

import { toast } from "@vantaloom/ui/components/sonner"
import { cn } from "@vantaloom/ui/lib/utils"

import { EmptyState } from "@vantaloom/plugin-sdk/shared/empty-state"
import { useT, useTranslateLabel } from "@vantaloom/plugin-sdk/shared/i18n"

import { problemText } from "../../../ui/reason"
import {
  LOOMNET_TRANSPORT_PANELS,
  type LoomnetTransportPanelEntry,
  type LoomnetTransportPanelProps,
  SettingsCard,
} from "../../../ui/transport-panels"
import { useLoomnet, useLoomnetValue } from "./api"
import { DeviceRow } from "./device-row"
import { DirectionalLinksCard } from "./directional-links-card"
import { NS } from "./i18n"
import { IdentityCard } from "./identity-card"
import { NetworkCheckCard } from "./network-check-card"

const REFRESH_MS = 2000

export function LoomNetSettingsPage() {
  const ctx = useWorkbench()
  const targetNodeId = ctx.backend.normalizeNodeId(ctx.backend.nodeId)
  return <LoomNetSettingsBody key={targetNodeId} targetNodeId={targetNodeId} />
}

function LoomNetSettingsBody({ targetNodeId }: { targetNodeId: string }) {
  const _t = useT(NS)
  const svc = useLoomnet()
  const selectSnap = React.useCallback(
    (s: NonNullable<typeof svc>) => s.snapshot(targetNodeId),
    [targetNodeId]
  )
  const snap = useLoomnetValue(selectSnap, null)
  const [advancedOpen, setAdvancedOpen] = React.useState(false)

  const refresh = React.useCallback(() => void svc?.refresh(targetNodeId), [svc, targetNodeId])
  React.useEffect(() => {
    if (!svc) return
    refresh()
    const timer = window.setInterval(refresh, REFRESH_MS)
    return () => window.clearInterval(timer)
  }, [refresh, svc])

  const recheck = async () => {
    try {
      await svc?.probeRoutes("", targetNodeId)
    } catch (err) {
      toast.error(_t("toast.error", { error: problemText(err instanceof Error ? err.message : String(err)) }))
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <NetworkCheckCard
        targetNodeId={targetNodeId}
        hub={snap?.hub}
        onFleetChanged={refresh}
        onRecheck={recheck}
        advancedOpen={advancedOpen}
        onToggleAdvanced={() => setAdvancedOpen((v) => !v)}
      />
      {advancedOpen ? (
        <>
          <fieldset className="flex min-w-0 flex-col gap-6" disabled={targetNodeId !== "local"}>
            <IdentityCard targetNodeId={targetNodeId} snap={snap} />
            <DirectionalLinksCard targetNodeId={targetNodeId} />
          </fieldset>
          <TransportPanels targetNodeId={targetNodeId} onFleetChanged={refresh} />
        </>
      ) : null}
      <DeviceList targetNodeId={targetNodeId} snap={snap} />
    </div>
  )
}

function DeviceList({ targetNodeId, snap }: { targetNodeId: string; snap: LoomNetSnapshot | null }) {
  const _t = useT(NS)
  const svc = useLoomnet()
  const [expanded, setExpanded] = React.useState<string | null>(null)
  const peers = React.useMemo(() => (snap?.machines ?? []).filter((m) => !m.isSelf), [snap?.machines])

  const change = async (run: () => Promise<void> | undefined, done?: string) => {
    try {
      await run()
      if (done) toast.success(done)
    } catch (err) {
      toast.error(_t("toast.error", { error: problemText(err instanceof Error ? err.message : String(err)) }))
    }
  }

  return (
    <SettingsCard
      title={_t("fleet.title")}
      meta={
        peers.length > 0 ? (
          <span className="text-label text-muted-foreground tabular-nums">{peers.length}</span>
        ) : undefined
      }
    >
      {peers.length === 0 ? (
        <EmptyState compact title={_t("fleet.empty")} />
      ) : (
        peers.map((peer) => (
          <DeviceRow
            key={peer.id}
            snapshot={snap}
            targetNodeId={targetNodeId}
            peer={peer}
            outbound={snap?.outboundEdges.find((e) => e.toNodeId === peer.id)}
            inbound={snap?.inboundEdges.find((e) => e.fromNodeId === peer.id)}
            hubEndpoint={snap?.hub?.hubEndpoint ?? ""}
            allPeers={peers}
            expanded={expanded === peer.id}
            onToggleExpand={() => setExpanded((cur) => (cur === peer.id ? null : peer.id))}
            onChangePref={(pref) =>
              change(() => svc?.setRoutePreference(peer.id, pref, targetNodeId), _t("toast.routeSaved"))
            }
            onToggleIsolate={() => change(() => svc?.setIsolation(peer.id, !peer.isolated, targetNodeId))}
            onRemove={() => change(() => svc?.removePeer(peer.id, targetNodeId))}
          />
        ))
      )}
    </SettingsCard>
  )
}

/** 各种连接方式自己的设置，一次看一种。 */
function TransportPanels(props: LoomnetTransportPanelProps) {
  const _t = useT(NS)
  const translateLabel = useTranslateLabel()
  const panels = useContributions<LoomnetTransportPanelEntry>(LOOMNET_TRANSPORT_PANELS)
  const [picked, setPicked] = React.useState("")
  const active = panels.find((p) => p.id === picked) ?? panels[0]
  if (!active) return null
  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center justify-between gap-3 px-1">
        <span className="text-body font-semibold text-foreground">{_t("transports.sectionLabel")}</span>
        {panels.length > 1 ? (
          <div className="inline-flex items-center rounded-lg border border-border bg-muted/50 p-0.5">
            {panels.map((p) => (
              <button
                key={p.id}
                type="button"
                aria-pressed={active.id === p.id}
                onClick={() => setPicked(p.id)}
                className={cn(
                  "flex h-7 items-center gap-1.5 rounded-md px-3 text-label transition-colors",
                  active.id === p.id
                    ? "bg-background font-medium text-foreground shadow-xs"
                    : "text-muted-foreground hover:text-foreground"
                )}
              >
                {p.icon ? <p.icon className="size-3.5" /> : <NetworkIcon className="size-3.5" />}
                <span>{translateLabel(p.label)}</span>
              </button>
            ))}
          </div>
        ) : null}
      </div>
      {active.render(props)}
    </div>
  )
}

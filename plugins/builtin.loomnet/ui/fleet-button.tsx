import * as React from "react"
import { LoomEdgeAuthState, type LoomNetSnapshot } from "@vantaloom/contracts"
import { MonitorIcon, Settings2Icon } from "lucide-react"
import { useWorkbench } from "@vantaloom/workbench-kernel"

import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuTrigger,
} from "@vantaloom/ui/components/context-menu"
import { Popover, PopoverContent, PopoverTrigger } from "@vantaloom/ui/components/popover"
import { cn } from "@vantaloom/ui/lib/utils"

import { SETTINGS_DIALOG_IDS, SETTINGS_EVENTS } from "@vantaloom/plugin-sdk/plugins/settings/extension-points"
import { Hint } from "@vantaloom/plugin-sdk/shared/hint"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"
import { parseReason, problemText } from "../../../ui/reason"
import { LOOMNET_SETTINGS_PAGE } from "../../../ui/transport-panels"
import { MENU_CONTENT_CLASS } from "@vantaloom/plugin-sdk/shared/menu"

import {
  type LoomnetService,
  machineDotClass,
  mapProtoTransport,
  useLoomnet,
  useLoomnetValue,
} from "./api"
import { linkedFrom } from "./device-state"
import { NS } from "./i18n"
import { transportText } from "./transport-text"
import {
  formatTrafficBytes,
  formatTrafficRate,
  hasTrafficActivity,
  toSafeNumber,
} from "./traffic-format"

const selectMachines = (service: LoomnetService) => service.machines()
const selectHub = (service: LoomnetService) => service.hub()
const selectFleetTraffic = (service: LoomnetService) => service.fleetTraffic()
const selectLive = (service: LoomnetService) => service.live()
const selectSnapshot = (service: LoomnetService) => service.snapshot()
const NO_MACHINES: never[] = []

function accessLabel(t: ReturnType<typeof useT>, snapshot: LoomNetSnapshot, id: string) {
  const out = snapshot.outboundEdges.find((edge) => edge.toNodeId === id)
  const inbound = snapshot.inboundEdges.some((edge) => edge.fromNodeId === id && edge.authState === LoomEdgeAuthState.GRANTED)
  const labels: string[] = []
  if (out?.authState === LoomEdgeAuthState.GRANTED) labels.push(t("fleet.outbound"))
  if (out?.authState === LoomEdgeAuthState.PENDING) labels.push(t("fleet.pending"))
  if (out?.authState === LoomEdgeAuthState.DENIED) labels.push(t("fleet.denied"))
  if (inbound) labels.push(t("fleet.inbound"))
  if (snapshot.transitHops.some((hop) => hop.active && [hop.bridgeNodeId, hop.sourceNodeId, hop.targetNodeId].includes(id))) {
    labels.push(t("dir.tabTransit"))
  }
  return labels.join(" · ") || t("fleet.noAccess")
}

export function DeviceConnectionsButton() {
  const _t = useT(NS)
  const ctx = useWorkbench()
  const svc = useLoomnet()
  const known = useLoomnetValue(selectMachines, NO_MACHINES)
  const snapshot = useLoomnetValue(selectSnapshot, null)
  const inbound = snapshot?.inboundEdges
  const machines = React.useMemo(
    () =>
      known.map((machine) => {
        const link = linkedFrom(machine, inbound ?? [])
        return link
          ? { ...machine, online: true, transport: mapProtoTransport(link.transport), latencyMs: link.rttMs || undefined }
          : machine
      }),
    [known, inbound]
  )
  const hub = useLoomnetValue(selectHub, null)
  const fleetTraffic = useLoomnetValue(selectFleetTraffic, null)
  const live = useLoomnetValue(selectLive, false)
  const [open, setOpen] = React.useState(false)

  React.useEffect(() => {
    if (!open || !svc || !live) return
    void svc.refresh("local")
    const timer = window.setInterval(() => {
      void svc.refresh("local")
    }, 2000)
    return () => window.clearInterval(timer)
  }, [live, open, svc])

  if (!hub) return null
  const online = machines.filter((machine) => machine.online).length
  const showFleetTraffic = machines.length > 1 && hasTrafficActivity(fleetTraffic)

  const openLoomSettings = () => {
    setOpen(false)
    ctx.emit(SETTINGS_EVENTS.open, SETTINGS_DIALOG_IDS.extensions, LOOMNET_SETTINGS_PAGE)
  }

  const notice = !live
    ? { alert: false, text: _t("status.offlineSnapshot") }
    : !hub.overlay
      ? { alert: true, text: _t("status.overlayOff") }
      : !hub.connected
        ? {
            alert: Boolean(hub.lastError) && parseReason(hub.lastError)?.code !== "signed-out",
            text: hub.lastError ? problemText(hub.lastError) : _t("check.hubConnecting"),
          }
        : null

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <ContextMenu>
        <Hint label={_t("button.label")} side="bottom" sideOffset={8} disabled={open}>
          <ContextMenuTrigger asChild>
            <PopoverTrigger asChild>
              <button
                type="button"
                aria-label={_t("button.label")}
                className={cn(
                  "flex h-[30px] w-9 items-center justify-center rounded-md text-foreground/62 transition-colors hover:bg-foreground/[0.045] hover:text-foreground dark:text-muted-foreground dark:hover:bg-foreground/[0.07] dark:hover:text-foreground",
                  open &&
                    "bg-foreground/[0.075] text-foreground dark:bg-foreground/[0.11] dark:text-foreground"
                )}
              >
                <MonitorIcon className="size-4" />
              </button>
            </PopoverTrigger>
          </ContextMenuTrigger>
        </Hint>
        <ContextMenuContent menuTarget={{ kind: "loomnet.fleet" }} className={MENU_CONTENT_CLASS}>
          <ContextMenuItem onSelect={() => setOpen(true)}>
            <MonitorIcon />
            {_t("action.viewDevices")}
          </ContextMenuItem>
          <ContextMenuItem onSelect={openLoomSettings}>
            <Settings2Icon />
            {_t("action.openSettings")}
          </ContextMenuItem>
        </ContextMenuContent>
      </ContextMenu>
      <PopoverContent
        align="start"
        sideOffset={6}
        className="w-68 max-w-[calc(100vw-16px)] gap-0 rounded-2xl border border-border bg-popover p-1 text-popover-foreground shadow-float"
      >
        <div className="flex flex-col">
          <div className="flex items-center justify-between gap-2 px-2.5 pt-1 pb-0.5 text-label text-muted-foreground/70">
            <span>{_t("button.label")}</span>
            <div className="flex items-center gap-1.5">
              <span className="tabular-nums">
                {online}/{machines.length} {_t("state.online")}
              </span>
              <Hint label={_t("action.openSettings")} side="bottom">
                <button
                  type="button"
                  aria-label={_t("action.openSettings")}
                  onClick={openLoomSettings}
                  className="vtl-press grid size-6 place-items-center rounded-md text-muted-foreground hover:bg-foreground/[0.06] hover:text-foreground"
                >
                  <Settings2Icon className="size-3.5" />
                </button>
              </Hint>
            </div>
          </div>
          {notice ? (
            <Hint label={notice.text} side="right">
              <div
                className={cn(
                  "truncate px-2.5 pb-0.5 text-label",
                  notice.alert ? "text-destructive" : "text-muted-foreground/70"
                )}
              >
                {notice.text}
              </div>
            </Hint>
          ) : null}
          <div className="max-h-72 overflow-y-auto">
            {machines.map((row) => {
              const pathInfo =
                row.activePathNames && row.activePathNames.length >= 3
                  ? ` (${row.activePathNames.join(" / ")})`
                  : ""
              const tfSuffix =
                !row.isSelf && hasTrafficActivity(row.traffic)
                  ? ` · ${_t("fleet.trafficTotals", {
                      tx: formatTrafficBytes(row.traffic?.txBytes),
                      rx: formatTrafficBytes(row.traffic?.rxBytes),
                    })}`
                  : ""
              const hintLabel = row.role
                ? `${row.name} · ${row.role}${pathInfo}${tfSuffix}`
                : `${row.name}${pathInfo}${tfSuffix}`
              return (
                <Hint key={row.id} label={hintLabel} side="right">
                  <div className="flex min-h-[26px] w-full items-center gap-2 rounded-md px-2.5 text-left text-body">
                    <div className="min-w-0 flex-1 py-1">
                      <div className="truncate text-foreground">{row.name}</div>
                      {!row.isSelf && snapshot ? (
                        <div className="text-label text-muted-foreground">
                          {row.isolated ? _t("fleet.paused") : accessLabel(_t, snapshot, row.id)}
                        </div>
                      ) : null}
                    </div>
                    <span className="flex shrink-0 items-center gap-1.5 text-label text-muted-foreground">
                      <span aria-hidden className={cn("size-1.5 rounded-full", machineDotClass(row))} />
                      <span>{transportText(_t, row.online ? row.transport : "offline", row.activePathNames)}</span>
                      {row.latencyMs !== undefined ? (
                        <span className="tabular-nums">{row.latencyMs}ms</span>
                      ) : null}
                    </span>
                  </div>
                </Hint>
              )
            })}
          </div>
          {showFleetTraffic && fleetTraffic ? (
            <Hint
              label={_t("fleet.trafficHint", {
                tx: formatTrafficBytes(fleetTraffic.txBytes),
                rx: formatTrafficBytes(fleetTraffic.rxBytes),
                streams: String(toSafeNumber(fleetTraffic.totalStreams)),
                errors: String(toSafeNumber(fleetTraffic.errorCount)),
              })}
              side="right"
            >
              <div className="mt-1 flex items-center justify-between gap-2 border-t border-border/60 px-2.5 pt-1.5 pb-0.5 font-mono text-caption text-muted-foreground tabular-nums">
                <span className="truncate">
                  {_t("fleet.trafficRates", {
                    tx: formatTrafficRate(fleetTraffic.txBytesPerSec),
                    rx: formatTrafficRate(fleetTraffic.rxBytesPerSec),
                  })}
                </span>
                <span className="shrink-0">
                  {_t("fleet.trafficStreams", { active: String(fleetTraffic.activeStreams) })}
                </span>
              </div>
            </Hint>
          ) : null}
        </div>
      </PopoverContent>
    </Popover>
  )
}

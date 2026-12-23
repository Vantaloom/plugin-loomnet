import * as React from "react"
import type { LoomHubStatus } from "@vantaloom/contracts"
import { ChevronRightIcon, Loader2Icon, RefreshCwIcon } from "lucide-react"
import { useContributions, useWorkbench } from "@vantaloom/workbench-kernel"

import { Button } from "@vantaloom/ui/components/button"
import { cn } from "@vantaloom/ui/lib/utils"

import { ACCOUNT_SETTINGS_PAGES } from "@vantaloom/plugin-sdk/plugins/account/api"
import { SETTINGS_DIALOG_IDS, SETTINGS_EVENTS } from "@vantaloom/plugin-sdk/plugins/settings/extension-points"
import { type TFunction, useT, useTranslateLabel } from "@vantaloom/plugin-sdk/shared/i18n"

import { reasonText } from "../../../ui/reason"
import {
  LOOMNET_CHECKS,
  type LoomnetCheck,
  type LoomnetCheckEntry,
  type LoomnetTransportPanelProps,
  SettingsCard,
  StatusTag,
} from "../../../ui/transport-panels"
import { NS } from "./i18n"
import { type HubState, hubState, isProxyProblem, leadingCheck } from "./network-verdict"

/** 底座「网络代理」设置页的 id。 */
const PROXY_SETTINGS_PAGE = "network-proxy"

interface Found {
  id: string
  label: string
  check: LoomnetCheck
}
type CheckProps = Parameters<LoomnetCheckEntry["useCheck"]>[0]

function OneCheck({ entry, props, children }: { entry: LoomnetCheckEntry; props: CheckProps; children: (check: LoomnetCheck | null) => React.ReactNode }) {
  return children(entry.useCheck(props))
}

/** 每种连接方式的检测各是一个钩子，一层套一层收齐结果。 */
function CollectChecks({ entries, found = [], props, children }: { entries: readonly LoomnetCheckEntry[]; found?: readonly Found[]; props: CheckProps; children: (found: readonly Found[]) => React.ReactNode }) {
  const label = useTranslateLabel()
  const [entry, ...rest] = entries
  if (!entry) return children(found)
  return (
    <OneCheck key={entry.id} entry={entry} props={props}>
      {(check) => (
        <CollectChecks entries={rest} props={props} found={check ? [...found, { id: entry.id, label: label(entry.label), check }] : found}>
          {children}
        </CollectChecks>
      )}
    </OneCheck>
  )
}

function CheckRow({ label, check }: { label: string; check: LoomnetCheck }) {
  const _t = useT(NS)
  const [open, setOpen] = React.useState(false)
  return (
    <div className="border-b border-border px-4 last:border-b-0">
      <div className="flex min-h-11 items-center justify-between gap-4">
        <div className="flex min-w-0 items-center gap-2">
          <span className="text-body text-foreground">{label}</span>
          {check.detail ? (
            <button
              type="button"
              aria-expanded={open}
              aria-label={`${label} ${_t("check.details")}`}
              onClick={() => setOpen((v) => !v)}
              className="flex h-6 items-center gap-0.5 rounded px-1 text-label text-muted-foreground transition-colors hover:text-foreground"
            >
              <ChevronRightIcon className="vtl-disclosure size-3" data-open={open} />
              {_t("check.details")}
            </button>
          ) : null}
        </div>
        <StatusTag tone={check.tone}>{check.tag}</StatusTag>
      </div>
      {open && check.detail ? (
        <div className="pb-2.5 font-mono text-label break-words text-muted-foreground">{check.detail}</div>
      ) : null}
    </div>
  )
}

function hubCheck(t: TFunction, state: HubState, hub: LoomHubStatus | undefined, open: (page: string) => void): LoomnetCheck {
  switch (state.kind) {
    case "checking":
      return { tone: "muted", tag: t("check.checking") }
    case "connected":
      return { tone: "ok", tag: t("check.connected"), detail: hub?.hubEndpoint }
    case "connecting":
      return { tone: "muted", tag: t("check.connecting"), detail: hub?.hubEndpoint, conclusion: t("check.hubConnecting") }
    case "signed-out":
      return {
        tone: "warn",
        tag: t("check.signedOut"),
        conclusion: t("check.needSignIn"),
        action: { label: t("check.signIn"), run: () => open(ACCOUNT_SETTINGS_PAGES.account) },
      }
    case "failed":
      return {
        tone: "bad",
        tag: t("check.unreachable"),
        detail: state.why.detail,
        conclusion: reasonText(state.why),
        action: isProxyProblem(state.why)
          ? { label: t("check.proxySettings"), run: () => open(PROXY_SETTINGS_PAGE) }
          : undefined,
      }
  }
}

function outgoingCheck(t: TFunction, state: HubState): LoomnetCheck {
  if (state.kind === "connected") return { tone: "ok", tag: t("check.yes") }
  if (state.kind === "failed" && isProxyProblem(state.why)) return { tone: "bad", tag: t("check.no") }
  return { tone: "muted", tag: t("check.unknown") }
}

export function NetworkCheckCard({
  targetNodeId,
  hub,
  onFleetChanged,
  onRecheck,
  advancedOpen,
  onToggleAdvanced,
}: LoomnetTransportPanelProps & {
  hub: LoomHubStatus | undefined
  onRecheck: () => Promise<void>
  advancedOpen: boolean
  onToggleAdvanced: () => void
}) {
  const _t = useT(NS)
  const ctx = useWorkbench()
  const entries = useContributions<LoomnetCheckEntry>(LOOMNET_CHECKS)
  const [rechecking, setRechecking] = React.useState(false)
  const state = hubState(hub)
  const local = targetNodeId === "local"
  const openPage = (page: string) => ctx.emit(SETTINGS_EVENTS.open, SETTINGS_DIALOG_IDS.settings, page)

  const recheck = async (found: readonly Found[]) => {
    setRechecking(true)
    try {
      await Promise.all([onRecheck(), ...found.map((f) => f.check.recheck?.())])
    } finally {
      setRechecking(false)
    }
  }

  return (
    <CollectChecks entries={entries} props={{ targetNodeId, onFleetChanged, hubEndpoint: hub?.hubEndpoint ?? "" }}>
      {(found) => {
        const hubRow = hubCheck(_t, state, hub, openPage)
        const lead = leadingCheck([hubRow]) ?? leadingCheck(found.map((f) => f.check))
        const conclusion =
          hub && !hub.overlayActive
            ? _t("status.overlayOff")
            : (lead?.conclusion ?? _t(state.kind === "connected" ? "check.canConnectOut" : "check.checking"))
        // 登录和代理只能在那台电脑上改。
        const action = lead === hubRow && !local ? undefined : lead?.action
        return (
          <SettingsCard
            title={_t("check.title")}
            action={
              <Button type="button" variant="ghost" size="xs" disabled={rechecking} onClick={() => void recheck(found)}>
                <RefreshCwIcon className={cn(rechecking && "animate-spin")} />
                {_t("check.recheck")}
              </Button>
            }
          >
            <CheckRow label={_t("check.hub")} check={hubRow} />
            <CheckRow label={_t("check.outgoing")} check={outgoingCheck(_t, state)} />
            {found.map((f) => (
              <CheckRow key={f.id} label={f.label} check={f.check} />
            ))}
            <div className="flex flex-col gap-3 border-t border-border px-4 py-3">
              <p role="status" className="text-body font-semibold text-foreground">
                {conclusion}
              </p>
              <div className="flex min-h-8 items-center justify-between gap-4">
                <button
                  type="button"
                  aria-expanded={advancedOpen}
                  onClick={onToggleAdvanced}
                  className="-ml-1 flex h-7 items-center gap-1 rounded px-1 text-label text-muted-foreground transition-colors hover:text-foreground"
                >
                  <ChevronRightIcon className="vtl-disclosure size-3.5" data-open={advancedOpen} />
                  {_t("check.advanced")}
                </button>
                {action ? (
                  <Button type="button" size="sm" variant={action.quiet ? "outline" : "default"} disabled={action.busy} onClick={action.run}>
                    {action.busy ? <Loader2Icon className="animate-spin" /> : null}
                    {action.label}
                  </Button>
                ) : null}
              </div>
            </div>
          </SettingsCard>
        )
      }}
    </CollectChecks>
  )
}

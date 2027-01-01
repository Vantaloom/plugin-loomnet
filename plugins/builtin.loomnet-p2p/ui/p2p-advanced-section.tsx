import * as React from "react"
import { ChevronRightIcon, InfoIcon, RefreshCwIcon } from "lucide-react"
import type { P2pSnapshot } from "@vantaloom/contracts"

import { Button } from "@vantaloom/ui/components/button"
import { Switch } from "@vantaloom/ui/components/switch"
import { cn } from "@vantaloom/ui/lib/utils"

import { Hint } from "@vantaloom/plugin-sdk/shared/hint"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { NS } from "./i18n"
import { P2pStunEditor } from "./p2p-stun-editor"

export function P2pSettingsRow({
  children,
  className,
}: {
  children: React.ReactNode
  className?: string
}) {
  return (
    <div
      className={cn(
        "flex min-h-12 items-center justify-between gap-4 border-b border-border px-4 py-2 last:border-b-0",
        className
      )}
    >
      {children}
    </div>
  )
}

export function P2pAdvancedSection({
  snap,
  mappedEndpoint,
  probing,
  savingCfg,
  showAdvanced,
  onToggleAdvanced,
  readOnly,
  onProbeNat,
  onUpdateCfg,
}: {
  snap: P2pSnapshot | null
  mappedEndpoint: string
  probing: boolean
  savingCfg: boolean
  showAdvanced: boolean
  onToggleAdvanced: () => void
  readOnly: boolean
  onProbeNat: () => void
  onUpdateCfg: (
    patch: Partial<{ enabled: boolean; autoMesh: boolean; birthday: boolean; stunServers: string[] }>
  ) => Promise<void> | void
}) {
  const _t = useT(NS)
  const [showStunEditor, setShowStunEditor] = React.useState(false)
  const nat = snap?.natProfile
  const stunServers = snap?.config?.stunServers ?? []
  const defaultStunServers = snap?.defaultStunServers ?? []
  const witnesses = nat?.witnesses ?? []
  const reachableCount = witnesses.filter((w) => w.reachable).length
  const shortBehavior = (nat?.behaviorLabel || "—").replace(/\s*\([^)]*\)/g, "").trim() || "—"
  const witnessList =
    witnesses
      .map((w) => `${w.stunServer} (${w.reachable ? `${w.rttMs}ms` : "offline"})`)
      .join(" · ") || "—"

  return (
    <div className="flex flex-col">
      <button
        type="button"
        aria-expanded={showAdvanced}
        onClick={onToggleAdvanced}
        className="flex h-10 w-full items-center gap-2 px-4 text-left text-label text-muted-foreground transition-colors hover:bg-foreground/[0.025] hover:text-foreground"
      >
        <ChevronRightIcon className="vtl-disclosure size-3.5 shrink-0" data-open={showAdvanced} />
        <span>{_t("advanced.toggle")}</span>
      </button>

      {showAdvanced ? (
        <div className="flex flex-col border-t border-border bg-foreground/[0.015]">
          <P2pSettingsRow>
            <div className="flex shrink-0 items-center gap-1.5">
              <span className="text-body text-foreground">{_t("advanced.natRow")}</span>
              <Hint
                label={`${nat?.behaviorLabel || "—"} · ${_t("advanced.witnessHint", { list: witnessList })}`}
                side="top"
              >
                <span className="grid size-5 place-items-center rounded text-muted-foreground hover:text-foreground">
                  <InfoIcon className="size-3.5" />
                </span>
              </Hint>
            </div>
            <div className="flex min-w-0 items-center justify-end gap-2.5">
              <span className="truncate font-mono text-label text-muted-foreground">
                {shortBehavior} · {mappedEndpoint}
              </span>
              <Button
                type="button"
                variant="outline"
                size="xs"
                disabled={probing}
                onClick={onProbeNat}
              >
                <RefreshCwIcon className={cn(probing && "animate-spin")} />
                {_t("advanced.reprobe")}
              </Button>
            </div>
          </P2pSettingsRow>

          <P2pSettingsRow>
            <div className="flex shrink-0 items-center gap-1.5">
              <span className="text-body text-foreground">{_t("stun.rowLabel")}</span>
              <Hint label={_t("stun.rowHint")} side="top">
                <span className="grid size-5 place-items-center rounded text-muted-foreground hover:text-foreground">
                  <InfoIcon className="size-3.5" />
                </span>
              </Hint>
            </div>
            <div className="flex min-w-0 items-center justify-end gap-2.5">
              <span className="truncate font-mono text-label text-muted-foreground tabular-nums">
                {_t("stun.summary", {
                  total: String(stunServers.length),
                  reachable: String(reachableCount),
                })}
              </span>
              <Button
                type="button"
                variant="outline"
                size="xs"
                aria-expanded={showStunEditor}
                disabled={readOnly}
                onClick={() => setShowStunEditor((v) => !v)}
              >
                {showStunEditor ? _t("stun.collapse") : _t("stun.manage")}
              </Button>
            </div>
          </P2pSettingsRow>

          {showStunEditor ? (
            <P2pStunEditor
              stunServers={stunServers}
              defaultStunServers={defaultStunServers}
              witnesses={witnesses}
              saving={savingCfg}
              onSaveStunServers={(next) => onUpdateCfg({ stunServers: next })}
            />
          ) : null}

          <P2pSettingsRow>
            <div className="flex items-center gap-1.5">
              <span className="text-body text-foreground">{_t("config.autoMeshUpgrade")}</span>
              <Hint label={_t("config.autoMeshHint")} side="top">
                <span className="grid size-5 place-items-center rounded text-muted-foreground hover:text-foreground">
                  <InfoIcon className="size-3.5" />
                </span>
              </Hint>
            </div>
            <Switch
              disabled={readOnly}
              checked={snap?.config?.autoMeshDirectUpgrade ?? true}
              onCheckedChange={(v) =>
                void Promise.resolve(onUpdateCfg({ autoMesh: v })).catch(() => {})
              }
            />
          </P2pSettingsRow>

          <P2pSettingsRow>
            <div className="flex items-center gap-1.5">
              <span className="text-body text-foreground">{_t("config.birthday")}</span>
              <Hint label={_t("config.birthdayHint")} side="top">
                <span className="grid size-5 place-items-center rounded text-muted-foreground hover:text-foreground">
                  <InfoIcon className="size-3.5" />
                </span>
              </Hint>
            </div>
            <Switch
              disabled={readOnly}
              checked={snap?.config?.enableBirthdayParadox ?? true}
              onCheckedChange={(v) =>
                void Promise.resolve(onUpdateCfg({ birthday: v })).catch(() => {})
              }
            />
          </P2pSettingsRow>

          <P2pSettingsRow>
            <span className="text-body text-foreground">{_t("config.enabled")}</span>
            <Switch
              disabled={readOnly}
              checked={snap?.config?.enabled ?? true}
              onCheckedChange={(v) =>
                void Promise.resolve(onUpdateCfg({ enabled: v })).catch(() => {})
              }
            />
          </P2pSettingsRow>
        </div>
      ) : null}
    </div>
  )
}

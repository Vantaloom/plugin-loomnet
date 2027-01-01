import * as React from "react"
import { ChevronRightIcon, InfoIcon } from "lucide-react"
import type { LanSnapshot } from "@vantaloom/contracts"

import { Input } from "@vantaloom/ui/components/input"
import { Switch } from "@vantaloom/ui/components/switch"
import { cn } from "@vantaloom/ui/lib/utils"

import { Hint } from "@vantaloom/plugin-sdk/shared/hint"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { NS } from "./i18n"

export function LanSettingsRow({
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

export function LanAdvancedSection({
  snap,
  pubHostInput,
  pubHostDirty,
  showAdvanced,
  onToggleAdvanced,
  readOnly,
  onPubHostChange,
  onPubHostCommit,
  onUpdateCfg,
}: {
  snap: LanSnapshot | null
  pubHostInput: string
  pubHostDirty: boolean
  showAdvanced: boolean
  onToggleAdvanced: () => void
  readOnly: boolean
  onPubHostChange: (val: string) => void
  onPubHostCommit: () => void
  onUpdateCfg: (
    patch: Partial<{ enabled: boolean; autoReconnect: boolean; upnp: boolean; pubHost: string }>
  ) => void
}) {
  const _t = useT(NS)
  const localEps = snap?.localEndpoints ?? []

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
          <LanSettingsRow>
            <span className="text-body text-foreground">{_t("config.autoReconnect")}</span>
            <Switch
              disabled={readOnly}
              checked={snap?.config?.autoConnectTrusted ?? true}
              onCheckedChange={(v) => onUpdateCfg({ autoReconnect: v })}
            />
          </LanSettingsRow>

          <LanSettingsRow>
            <div className="flex min-w-0 items-center gap-2">
              <span className="text-body text-foreground">{_t("config.upnp")}</span>
              <Hint label={_t("config.upnpHint")} side="top">
                <span className="grid size-5 place-items-center rounded text-muted-foreground hover:text-foreground">
                  <InfoIcon className="size-3.5" />
                </span>
              </Hint>
              {snap?.portMapping?.active ? (
                <span className="rounded-md bg-success/10 px-1.5 font-mono text-caption leading-5 text-success-ink">
                  {_t("config.mappedActive", {
                    proto: snap.portMapping.protocol,
                    addr: `${snap.portMapping.externalIp}:${snap.portMapping.externalPort}`,
                  })}
                </span>
              ) : null}
            </div>
            <Switch
              disabled={readOnly}
              checked={snap?.config?.upnpNatPmpEnabled ?? false}
              onCheckedChange={(v) => onUpdateCfg({ upnp: v })}
            />
          </LanSettingsRow>

          <LanSettingsRow>
            <div className="flex shrink-0 items-center gap-1.5">
              <span className="text-body text-foreground">{_t("config.publicHostPort")}</span>
              <Hint label={_t("config.publicHint")} side="top">
                <span className="grid size-5 place-items-center rounded text-muted-foreground hover:text-foreground">
                  <InfoIcon className="size-3.5" />
                </span>
              </Hint>
            </div>
            <Input
              disabled={readOnly}
              value={pubHostInput}
              onChange={(e) => onPubHostChange(e.target.value)}
              onBlur={() => {
                if (pubHostDirty) onPubHostCommit()
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter") e.currentTarget.blur()
              }}
              placeholder={_t("config.publicPlaceholder")}
              className="h-8 w-64 font-mono text-label"
            />
          </LanSettingsRow>

          <LanSettingsRow>
            <div className="flex items-center gap-1.5">
              <span className="text-body text-foreground">{_t("config.enabled")}</span>
              {localEps.length > 0 ? (
                <Hint label={_t("config.enabledHint", { endpoints: localEps.join(" · ") })} side="top">
                  <span className="grid size-5 place-items-center rounded text-muted-foreground hover:text-foreground">
                    <InfoIcon className="size-3.5" />
                  </span>
                </Hint>
              ) : null}
            </div>
            <Switch
              disabled={readOnly}
              checked={snap?.config?.enabled ?? true}
              onCheckedChange={(v) => onUpdateCfg({ enabled: v })}
            />
          </LanSettingsRow>
        </div>
      ) : null}
    </div>
  )
}

import * as React from "react"
import { create } from "@bufbuild/protobuf"
import { PublicConfigSchema, type PublicConfig } from "@vantaloom/contracts"
import { Loader2Icon } from "lucide-react"

import { Button } from "@vantaloom/ui/components/button"
import { Input } from "@vantaloom/ui/components/input"
import { NumberInput } from "@vantaloom/ui/components/number-input"
import { OptionSelect } from "@vantaloom/ui/components/option-select"
import { Switch } from "@vantaloom/ui/components/switch"
import { useWorkbench } from "@vantaloom/workbench-kernel"

import { ACCOUNT_SETTINGS_PAGES } from "@vantaloom/plugin-sdk/plugins/account/api"
import { SETTINGS_DIALOG_IDS, SETTINGS_EVENTS } from "@vantaloom/plugin-sdk/plugins/settings/extension-points"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { parseReason, problemText } from "../../../ui/reason"
import { formatBytes } from "../../../ui/bytes"
import { SettingsCard, type LoomnetTransportPanelProps } from "../../../ui/transport-panels"
import { entryAction } from "./entry-check"
import { entryState } from "./entry-state"
import { NS } from "./i18n"
import { usePublicEntry } from "./use-public-entry"

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex min-h-12 items-center justify-between gap-4 border-b border-border px-4 py-2 last:border-b-0">
      <span className="shrink-0 text-body text-foreground">{label}</span>
      {children}
    </div>
  )
}

export function LoomNetPublicPanel({ targetNodeId, onFleetChanged }: LoomnetTransportPanelProps) {
  const ctx = useWorkbench()
  const t = useT(NS)
  const local = ctx.backend.normalizeNodeId(targetNodeId) === "local"
  const entry = usePublicEntry(local, onFleetChanged)
  const [draft, setDraft] = React.useState<PublicConfig>()

  if (!local) return <p className="text-body text-muted-foreground">{t("local")}</p>
  const { status, busy } = entry
  const cfg = draft ?? status?.config
  if (!status || !cfg) {
    return (
      <p role={entry.error ? "alert" : undefined} className={entry.error ? "text-body text-destructive" : "text-body text-muted-foreground"}>
        {entry.error ? problemText(entry.error) : t("waiting")}
      </p>
    )
  }

  const state = entryState(status)
  const action = entryAction(t, entry)
  const why = parseReason(status.issue)
  const update = (patch: Partial<PublicConfig>) => setDraft(create(PublicConfigSchema, { ...cfg, ...patch }))
  const invalid = [cfg.port, cfg.publicPort, cfg.limit, cfg.mbps].some(Number.isNaN)
  const number = (key: "port" | "publicPort" | "mbps" | "limit", max: number, unit?: string) => (
    <NumberInput
      aria-label={t(key)}
      value={cfg[key]}
      min={1}
      max={max}
      unit={unit}
      disabled={busy}
      onValueChange={(value) => update({ [key]: value })}
      className="w-32"
    />
  )
  const summary = entry.error || status.issue
    ? problemText(entry.error || status.issue)
    : t(state.kind === "open" ? "conclusion.open" : state.kind === "checking" ? "conclusion.checking" : "conclusion.closed")

  return (
    <div className="flex flex-col gap-4">
      <SettingsCard title={t("state")}>
        <div className="flex min-h-14 items-center justify-between gap-4 border-b border-border px-4 py-2">
          <div className="min-w-0">
            <div role={entry.error || why ? "alert" : undefined} className="text-body font-medium text-foreground">
              {summary}
            </div>
            {why?.detail || state.kind === "open" ? (
              <div className="truncate font-mono text-label text-muted-foreground">
                {why?.detail || `${status.endpoint} · ${status.latency} ms`}
              </div>
            ) : null}
          </div>
          {why?.code === "signed-out" ? (
            <Button
              type="button"
              size="sm"
              onClick={() => ctx.emit(SETTINGS_EVENTS.open, SETTINGS_DIALOG_IDS.settings, ACCOUNT_SETTINGS_PAGES.account)}
            >
              {t("signIn")}
            </Button>
          ) : action ? (
            <Button type="button" size="sm" variant={action.quiet ? "outline" : "default"} disabled={action.busy} onClick={action.run}>
              {action.busy ? <Loader2Icon className="animate-spin" /> : null}
              {action.label}
            </Button>
          ) : null}
        </div>
        <Row label={t("bind")}>
          <OptionSelect
            className="w-80 max-w-full"
            aria-label={t("bind")}
            value={`${cfg.adapter}/${cfg.bind}`}
            placeholder={t("select")}
            disabled={busy}
            onValueChange={(value) => {
              const picked = status.interfaces.find((a) => `${a.name}/${a.address}` === value)
              if (picked) update({ bind: picked.address, adapter: picked.name })
            }}
            options={status.interfaces.map((a) => ({
              value: `${a.name}/${a.address}`,
              label: `${a.name} · ${a.address} · ${a.online ? t("online") : t("offline")}`,
              disabled: !a.online,
            }))}
          />
        </Row>
        <Row label={t("host")}>
          <Input
            aria-label={t("host")}
            value={cfg.host}
            placeholder={t("auto")}
            disabled={busy}
            onChange={(e) => update({ host: e.target.value })}
            className="h-8 w-80 max-w-full text-body"
          />
        </Row>
        <Row label={t("port")}>{number("port", 65535)}</Row>
        <Row label={t("publicPort")}>{number("publicPort", 65535)}</Row>
        <Row label={t("relay")}>
          <Switch aria-label={t("relay")} checked={cfg.relay} disabled={busy} onCheckedChange={(relay) => update({ relay })} />
        </Row>
        <Row label={t("limit")}>{number("limit", 256)}</Row>
        <Row label={t("mbps")}>{number("mbps", 10000, "Mbps")}</Row>
        <div className="flex justify-end px-4 py-2.5">
          <Button
            type="button"
            size="sm"
            disabled={busy || !draft || invalid}
            onClick={() => void entry.save(cfg).then((ok) => ok && setDraft(undefined))}
          >
            {t("save")}
          </Button>
        </div>
      </SettingsCard>
      {status.streams.length > 0 ? (
        <SettingsCard
          title={t("streams")}
          meta={<span className="text-label text-muted-foreground tabular-nums">{t("total", { size: formatBytes(status.totalBytes) })}</span>}
        >
          {status.streams.map((s) => (
            <div key={s.id} className="flex min-h-12 items-center justify-between gap-3 border-b border-border px-4 py-2 last:border-b-0">
              <span className="min-w-0 flex-1 truncate text-body">{s.path}</span>
              <span className="shrink-0 text-label text-muted-foreground tabular-nums">
                {formatBytes(s.rate)}/s · {formatBytes(s.bytes)}
              </span>
              <Button type="button" variant="outline" size="xs" disabled={busy} onClick={() => void entry.disconnect(s.id)}>
                {t("disconnect")}
              </Button>
            </div>
          ))}
        </SettingsCard>
      ) : null}
    </div>
  )
}

export function LoomNetPublicStandalonePage() {
  return <LoomNetPublicPanel targetNodeId="local" onFleetChanged={() => {}} />
}

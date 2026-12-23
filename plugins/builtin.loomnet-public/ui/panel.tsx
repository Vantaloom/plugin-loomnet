import * as React from "react"
import { create } from "@bufbuild/protobuf"
import {
  LoomNetPublicService,
  PublicConfigSchema,
  PublicControlRequestSchema,
  type PublicConfig,
  type PublicControlResponse,
} from "@vantaloom/contracts"
import { Button } from "@vantaloom/ui/components/button"
import { Input } from "@vantaloom/ui/components/input"
import { NumberInput } from "@vantaloom/ui/components/number-input"
import { OptionSelect } from "@vantaloom/ui/components/option-select"
import { Switch } from "@vantaloom/ui/components/switch"
import { useWorkbench } from "@vantaloom/workbench-kernel"
import { SettingsCard, type LoomnetTransportPanelProps } from "../../../ui/transport-panels"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"
import { NS } from "./i18n"

export function LoomNetPublicPanel({ targetNodeId, onFleetChanged }: LoomnetTransportPanelProps) {
  const ctx = useWorkbench()
  const t = useT(NS)
  const [status, setStatus] = React.useState<PublicControlResponse>()
  const [draft, setDraft] = React.useState<PublicConfig>()
  const [issue, setIssue] = React.useState("")
  const [actionIssue, setActionIssue] = React.useState("")
  const [busy, setBusy] = React.useState(false)
  const pending = React.useRef(0)
  const local = ctx.backend.normalizeNodeId(targetNodeId) === "local"
  const call = React.useCallback(
    async (action: string, config?: PublicConfig, streamId?: string) => {
      const seq = ++pending.current
      try {
        const client = ctx.backend.transport.client(LoomNetPublicService)
        const next = await client.publicControl(
          create(PublicControlRequestSchema, { action, config, streamId }),
        )
        if (seq !== pending.current) return
        setStatus(next)
        setIssue(next.issue)
        if (action !== "status") setActionIssue(next.issue)
        if (action === "save") setDraft(undefined)
      } catch (e) {
        if (seq !== pending.current) return
        if (action === "status") setIssue(String(e))
        else setActionIssue(String(e))
      }
    },
    [ctx],
  )

  React.useEffect(() => {
    if (!local || busy) return
    void call("status")
    const timer = window.setInterval(() => void call("status"), 3000)
    return () => window.clearInterval(timer)
  }, [busy, call, local])

  if (!local) return <p>{t("local")}</p>
  const cfg = draft ?? status?.config
  if (!status || !cfg) return <p>{issue || t("waiting")}</p>

  const update = (patch: Partial<PublicConfig>) => setDraft(create(PublicConfigSchema, { ...cfg, ...patch }))
  const run = async (action: string, id?: string) => {
    setBusy(true)
    try {
      const config = action === "save" ? create(PublicConfigSchema, {
        ...cfg,
        allowed: cfg.allowed.filter((deviceId) => status.devices.some((d) => d.id === deviceId)),
      }) : undefined
      await call(action, config, id)
      onFleetChanged()
    } finally {
      setBusy(false)
    }
  }
  const numeric = (key: "port" | "publicPort" | "mbps" | "limit", max: number) => (
    <label className="flex flex-col gap-1.5">
      {t(key)}
      <NumberInput
        value={cfg[key]}
        min={1}
        max={max}
        disabled={busy}
        onValueChange={(value) => update({ [key]: value })}
        className="text-left"
      />
    </label>
  )
  const invalid = [cfg.port, cfg.publicPort, cfg.limit, cfg.mbps].some(Number.isNaN)
  return (
    <div className="flex flex-col gap-4 text-body">
      {(issue || actionIssue) && (
        <p role="alert" className="text-destructive">
          {issue || actionIssue}
        </p>
      )}
      <SettingsCard
        title={t("state")}
        meta={status.published ? t("published") : status.listening ? t("listening") : t("client")}
      >
        <div className="grid grid-cols-2 gap-4 p-4">
          <label className="col-span-2 flex items-center gap-2">
            <Switch checked={cfg.listen} disabled={busy} onCheckedChange={(listen) => update({ listen })} />
            {t("listen")}
          </label>
          <label className="flex min-w-0 flex-col gap-1.5">
            {t("bind")}
            <OptionSelect
              className="w-full"
              value={cfg.adapter + "/" + cfg.bind}
              placeholder={t("select")}
              disabled={busy}
              onValueChange={(value) => {
                const selected = status.interfaces.find((a) => a.name + "/" + a.address === value)
                if (selected) update({ bind: selected.address, adapter: selected.name })
              }}
              options={status.interfaces.map((a) => ({
                value: a.name + "/" + a.address,
                label: `${a.name} · ${a.address.includes(":") ? "IPv6" : "IPv4"} ${a.address} · ${a.online ? t("online") : t("offline")}`,
                disabled: !a.online,
              }))}
            />
          </label>
          <label className="flex flex-col gap-1.5">
            {t("host")}
            <Input
              value={cfg.host}
              placeholder={t("auto")}
              disabled={busy}
              onChange={(e) => update({ host: e.target.value })}
            />
          </label>
          {numeric("port", 65535)}
          {numeric("publicPort", 65535)}
          <label className="col-span-2 flex items-center gap-2">
            <Switch checked={cfg.relay} disabled={busy} onCheckedChange={(relay) => update({ relay })} />
            {t("relay")}
          </label>
          {numeric("limit", 256)}
          {numeric("mbps", 10000)}
          <div className="col-span-2 flex flex-wrap items-center gap-3">
            <strong>{t("allowed")}</strong>
            {!status.devices.length && t("empty")}
            {status.devices.map((d) => (
              <label key={d.id} className="flex items-center gap-2">
                <Switch
                  checked={cfg.allowed.includes(d.id)}
                  disabled={busy}
                  onCheckedChange={(on) =>
                    update({ allowed: on ? [...cfg.allowed, d.id] : cfg.allowed.filter((id) => id !== d.id) })
                  }
                />
                {d.name}
                {d.connected && " · " + t("connected")}
              </label>
            ))}
          </div>
          <div className="col-span-2 flex flex-wrap gap-2">
            <Button type="button" variant="outline" disabled={busy || !draft || invalid} onClick={() => void run("save")}>
              {status.published ? t("save") : t("saveNew")}
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={busy || !!draft || !status.listening}
              onClick={() => void run("test")}
            >
              {t("test")}
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={busy || !!draft || !status.listening || !status.verified || status.published || !cfg.allowed.length}
              onClick={() => void run("publish")}
            >
              {t("publish")}
            </Button>
            {status.published && (
              <Button type="button" variant="outline" disabled={busy} onClick={() => void run("withdraw")}>
                {t("withdraw")}
              </Button>
            )}
          </div>
          <div className="col-span-2 text-muted-foreground">
            {status.listening ? t("listening") + " · " + status.config?.bind : t("disabled")} ·{" "}
            {status.verified
              ? [
                  status.endpoint,
                  t("verified"),
                  String(status.latency) + " ms",
                  new Date(Number(status.verified)).toLocaleString(),
                ].join(" · ")
              : t("none")}
          </div>
        </div>
      </SettingsCard>
      <SettingsCard title={t("streams")} meta={t("total") + " " + status.totalBytes.toString() + " B"}>
        {status.streams.map((s) => (
          <div key={s.id} className="flex items-center justify-between gap-3 px-4 py-2">
            <span>{s.path}</span>
            <span>
              {s.rate.toString()} B/s · {s.bytes.toString()} B
            </span>
            <Button type="button" variant="outline" disabled={busy} onClick={() => void run("disconnect", s.id)}>
              {t("disconnect")}
            </Button>
          </div>
        ))}
      </SettingsCard>
    </div>
  )
}

export function LoomNetPublicStandalonePage() {
  return <LoomNetPublicPanel targetNodeId="local" onFleetChanged={() => {}} />
}

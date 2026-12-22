import * as React from "react"
import { create } from "@bufbuild/protobuf"
import {
  LoomNetPublicService,
  PublicConfigSchema,
  PublicControlRequestSchema,
  type PublicConfig,
  type PublicControlResponse,
} from "@vantaloom/contracts"
import { useWorkbench } from "@vantaloom/workbench-kernel"
import { SettingsCard, type LoomnetTransportPanelProps } from "../../../ui/transport-panels"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"
import { NS } from "./i18n"

const control = "h-8 rounded-md border border-border bg-background px-2 text-body"
const button = "h-8 rounded-md border border-border px-3 text-body hover:bg-muted disabled:opacity-50"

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
      <input
        className={control}
        type="number"
        min={1}
        max={max}
        value={cfg[key] || ""}
        onChange={(e) => update({ [key]: Number(e.target.value) })}
      />
    </label>
  )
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
        <fieldset disabled={busy} className="grid grid-cols-2 gap-4 p-4">
          <label className="col-span-2 flex items-center gap-2">
            <input
              type="checkbox"
              checked={cfg.listen}
              onChange={(e) => update({ listen: e.target.checked })}
            />
            {t("listen")}
          </label>
          <label className="flex min-w-0 flex-col gap-1.5">
            {t("bind")}
            <select
              className={control}
              value={cfg.adapter + "/" + cfg.bind}
              onChange={(e) => {
                const selected = status.interfaces.find((a) => a.name + "/" + a.address === e.target.value)
                if (selected) update({ bind: selected.address, adapter: selected.name })
              }}
            >
              <option value="/" disabled>
                {t("select")}
              </option>
              {status.interfaces.map((a) => (
                <option key={a.name + a.address} value={a.name + "/" + a.address} disabled={!a.online}>
                  {a.name} · {a.address.includes(":") ? "IPv6" : "IPv4"} {a.address} ·{" "}
                  {a.online ? t("online") : t("offline")}
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1.5">
            {t("host")}
            <input
              className={control}
              value={cfg.host}
              placeholder={t("auto")}
              onChange={(e) => update({ host: e.target.value })}
            />
          </label>
          {numeric("port", 65535)}
          {numeric("publicPort", 65535)}
          <label className="col-span-2 flex items-center gap-2">
            <input
              type="checkbox"
              checked={cfg.relay}
              onChange={(e) => update({ relay: e.target.checked })}
            />
            {t("relay")}
          </label>
          {numeric("limit", 256)}
          {numeric("mbps", 10000)}
          <div className="col-span-2 flex flex-wrap items-center gap-3">
            <strong>{t("allowed")}</strong>
            {!status.devices.length && t("empty")}
            {status.devices.map((d) => (
              <label key={d.id} className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={cfg.allowed.includes(d.id)}
                  onChange={(e) =>
                    update({
                      allowed: e.target.checked
                        ? [...cfg.allowed, d.id]
                        : cfg.allowed.filter((id) => id !== d.id),
                    })
                  }
                />
                {d.name}
                {d.connected && " · " + t("connected")}
              </label>
            ))}
          </div>
          <div className="col-span-2 flex flex-wrap gap-2">
            <button className={button} disabled={!draft} onClick={() => void run("save")}>
              {status.published ? t("save") : t("saveNew")}
            </button>
            <button
              className={button}
              disabled={!!draft || !status.listening}
              onClick={() => void run("test")}
            >
              {t("test")}
            </button>
            <button
              className={button}
              disabled={!!draft || !status.listening || !status.verified || status.published || !cfg.allowed.length}
              onClick={() => void run("publish")}
            >
              {t("publish")}
            </button>
            {status.published && (
              <button className={button} onClick={() => void run("withdraw")}>
                {t("withdraw")}
              </button>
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
        </fieldset>
      </SettingsCard>
      <SettingsCard title={t("streams")} meta={t("total") + " " + status.totalBytes.toString() + " B"}>
        {status.streams.map((s) => (
          <div key={s.id} className="flex items-center justify-between gap-3 px-4 py-2">
            <span>{s.path}</span>
            <span>
              {s.rate.toString()} B/s · {s.bytes.toString()} B
            </span>
            <button disabled={busy} className={button} onClick={() => void run("disconnect", s.id)}>
              {t("disconnect")}
            </button>
          </div>
        ))}
      </SettingsCard>
    </div>
  )
}

export function LoomNetPublicStandalonePage() {
  return <LoomNetPublicPanel targetNodeId="local" onFleetChanged={() => {}} />
}

import * as React from "react"
import { create } from "@bufbuild/protobuf"
import {
  CheckCircle2Icon,
  CheckIcon,
  CopyIcon,
  InfoIcon,
  KeyRoundIcon,
  LinkIcon,
  RadarIcon,
} from "lucide-react"
import {
  CommandMetaSchema,
  ConnectLanPeerRequestSchema,
  GenerateLanPairingTicketRequestSchema,
  GetLanSnapshotRequestSchema,
  type LanSnapshot,
  LanTransportConfigSchema,
  LoomNetLanService,
  NodeTargetSchema,
  ScanLanNowRequestSchema,
  UpdateLanConfigRequestSchema,
} from "@vantaloom/contracts"
import { useWorkbench } from "@vantaloom/workbench-kernel"

import { Button } from "@vantaloom/ui/components/button"
import { Input } from "@vantaloom/ui/components/input"
import { toast } from "@vantaloom/ui/components/sonner"
import { cn } from "@vantaloom/ui/lib/utils"

import type { LoomnetTransportPanelProps } from "../../../ui/transport-panels"
import { Hint } from "@vantaloom/plugin-sdk/shared/hint"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { NS } from "./i18n"
import { LanAdvancedSection, LanSettingsRow as SettingsRow } from "./lan-advanced-section"

function SettingsCard({
  title,
  meta,
  action,
  children,
}: {
  title: string
  meta?: React.ReactNode
  action?: React.ReactNode
  children: React.ReactNode
}) {
  return (
    <section className="overflow-hidden rounded-xl border border-border">
      <div className="flex h-11 items-center justify-between gap-3 border-b border-border px-4">
        <div className="flex min-w-0 items-baseline gap-2">
          <h3 className="text-body font-semibold text-foreground">{title}</h3>
          {meta ? (
            <span className="truncate font-mono text-label text-muted-foreground">{meta}</span>
          ) : null}
        </div>
        {action ? <div className="flex shrink-0 items-center gap-1.5">{action}</div> : null}
      </div>
      <div className="flex flex-col">{children}</div>
    </section>
  )
}

function formatPinGroups(pin: string): string {
  const digits = pin.trim()
  return digits.length === 6 ? `${digits.slice(0, 3)} ${digits.slice(3)}` : digits
}

export function LoomNetLanPanel({ targetNodeId, onFleetChanged }: LoomnetTransportPanelProps) {
  const _t = useT(NS)
  const ctx = useWorkbench()
  const cleanNode = ctx.backend?.normalizeNodeId
    ? ctx.backend.normalizeNodeId(targetNodeId)
    : targetNodeId.trim() || "local"

  const [snap, setSnap] = React.useState<LanSnapshot | null>(null)
  const [scanning, setScanning] = React.useState(false)
  const [mintedPin, setMintedPin] = React.useState("")
  const [mintedTicket, setMintedTicket] = React.useState("")
  const [copiedLink, setCopiedLink] = React.useState(false)
  const [ticketInput, setTicketInput] = React.useState("")
  const [pinByPeer, setPinByPeer] = React.useState<Record<string, string>>({})
  const [pubHostInput, setPubHostInput] = React.useState("")
  const [pubHostDirty, setPubHostDirty] = React.useState(false)
  const [showAdvanced, setShowAdvanced] = React.useState(cleanNode !== "local")

  const rpc = React.useCallback(() => ctx.backend.transport.client(LoomNetLanService), [ctx])
  const headers = React.useMemo(
    () => (cleanNode === "local" ? undefined : { "X-Vantaloom-Node-Id": cleanNode }),
    [cleanNode]
  )
  const cmdMeta = React.useCallback(
    () =>
      create(CommandMetaSchema, {
        commandId: `cmd-lan-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        targetNodeId: cleanNode,
      }),
    [cleanNode]
  )

  const pull = React.useCallback(async () => {
    try {
      const res = await rpc().getLanSnapshot(
        create(GetLanSnapshotRequestSchema, {
          target: create(NodeTargetSchema, { nodeId: cleanNode }),
        }),
        { headers }
      )
      if (res.snapshot) {
        setSnap(res.snapshot)
        if (!pubHostDirty) {
          setPubHostInput(res.snapshot.config?.publicAdvertiseHostPort ?? "")
        }
      }
    } catch {
      // Plugin starting up
    }
  }, [cleanNode, headers, pubHostDirty, rpc])

  React.useEffect(() => {
    void pull()
  }, [pull])

  const reportErr = (err: unknown) => {
    toast.error(_t("toast.error", { error: err instanceof Error ? err.message : String(err) }))
  }

  const handleScan = async () => {
    setScanning(true)
    try {
      const res = await rpc().scanLanNow(create(ScanLanNowRequestSchema, { meta: cmdMeta() }), {
        headers,
      })
      if (res.snapshot) setSnap(res.snapshot)
    } catch (err) {
      reportErr(err)
    } finally {
      setScanning(false)
    }
  }

  const handleGeneratePin = async () => {
    try {
      const res = await rpc().generateLanPairingTicket(
        create(GenerateLanPairingTicketRequestSchema, { meta: cmdMeta() }),
        { headers }
      )
      setMintedPin(res.pinCode)
      setMintedTicket(res.ticket)
      await navigator.clipboard.writeText(res.ticket).catch(() => {})
      toast.success(_t("toast.pinReady"))
    } catch (err) {
      reportErr(err)
    }
  }

  const handleCopyLink = async () => {
    if (!mintedTicket) return
    await navigator.clipboard.writeText(mintedTicket).catch(() => {})
    setCopiedLink(true)
    toast.success(_t("toast.linkCopied"))
    setTimeout(() => setCopiedLink(false), 1500)
  }

  const handleConnectTicket = async () => {
    if (!ticketInput.trim()) return
    try {
      const res = await rpc().connectLanPeer(
        create(ConnectLanPeerRequestSchema, {
          meta: cmdMeta(),
          ticket: ticketInput.trim(),
        }),
        { headers }
      )
      if (!res.ok) throw new Error(res.errorMessage)
      if (res.snapshot) setSnap(res.snapshot)
      setTicketInput("")
      toast.success(_t("toast.paired", { rtt: String(res.rttMs) }))
      onFleetChanged()
    } catch (err) {
      reportErr(err)
    }
  }

  const handlePairDiscovered = async (hostPort: string, spki: string, nodeId: string) => {
    const pin = (pinByPeer[nodeId] ?? "").trim()
    try {
      const res = await rpc().connectLanPeer(
        create(ConnectLanPeerRequestSchema, {
          meta: cmdMeta(),
          hostPort,
          spkiFingerprint: spki,
          pinCode: pin,
        }),
        { headers }
      )
      if (!res.ok) throw new Error(res.errorMessage)
      if (res.snapshot) setSnap(res.snapshot)
      toast.success(_t("toast.paired", { rtt: String(res.rttMs) }))
      onFleetChanged()
    } catch (err) {
      reportErr(err)
    }
  }

  const updateCfg = async (
    patch: Partial<{ enabled: boolean; upnp: boolean; autoReconnect: boolean; pubHost: string }>
  ) => {
    const cur = snap?.config
    try {
      const res = await rpc().updateLanConfig(
        create(UpdateLanConfigRequestSchema, {
          meta: cmdMeta(),
          config: create(LanTransportConfigSchema, {
            enabled: patch.enabled ?? cur?.enabled ?? true,
            listenPort: cur?.listenPort ?? 0,
            multicastDiscovery: cur?.multicastDiscovery ?? true,
            subnetBroadcastDiscovery: cur?.subnetBroadcastDiscovery ?? true,
            ipv6Discovery: cur?.ipv6Discovery ?? true,
            autoConnectTrusted: patch.autoReconnect ?? cur?.autoConnectTrusted ?? true,
            upnpNatPmpEnabled: patch.upnp ?? cur?.upnpNatPmpEnabled ?? false,
            publicAdvertiseHostPort: patch.pubHost ?? cur?.publicAdvertiseHostPort ?? "",
          }),
        }),
        { headers }
      )
      if (res.snapshot) setSnap(res.snapshot)
      setPubHostDirty(false)
      toast.success(_t("toast.saved"))
      onFleetChanged()
    } catch (err) {
      reportErr(err)
    }
  }

  const discovered = snap?.discoveredPeers ?? []
  return (
    <div className="flex flex-col gap-4">
      <SettingsCard
        title={_t("discover.title")}
        meta={discovered.length > 0 ? String(discovered.length) : undefined}
        action={
          <>
            <Button
              type="button"
              variant="ghost"
              size="xs"
              disabled={cleanNode !== "local"}
              onClick={() => void handleGeneratePin()}
            >
              <KeyRoundIcon />
              {mintedPin ? _t("discover.refreshPin") : _t("discover.showMyPin")}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="xs"
              disabled={scanning}
              onClick={() => void handleScan()}
            >
              <RadarIcon className={cn(scanning && "animate-spin")} />
              {_t("discover.scan")}
            </Button>
          </>
        }
      >
        {mintedPin ? (
          <SettingsRow className="bg-info/5">
            <span className="text-body text-foreground">{_t("discover.myPinTitle")}</span>
            <div className="flex shrink-0 items-center gap-2">
              <span className="rounded-lg border border-info/30 bg-background px-3 py-1 font-mono text-lead font-semibold tracking-widest text-foreground tabular-nums">
                {formatPinGroups(mintedPin)}
              </span>
              {mintedTicket ? (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void handleCopyLink()}
                >
                  {copiedLink ? <CheckIcon className="vtl-pop-in text-success-ink" /> : <CopyIcon />}
                  {_t("discover.copyLink")}
                </Button>
              ) : null}
            </div>
          </SettingsRow>
        ) : null}

        {discovered.length === 0 ? (
          <SettingsRow className="justify-center text-body text-muted-foreground">
            {_t("discover.empty")}
          </SettingsRow>
        ) : (
          discovered.map((p) => (
            <SettingsRow key={p.spkiFingerprint}>
              <div className="flex min-w-0 flex-1 items-center gap-2.5">
                <span
                  className={cn(
                    "size-2 shrink-0 rounded-full",
                    p.connected ? "bg-success" : "bg-info"
                  )}
                />
                <Hint
                  label={_t("discover.verifiedHint", {
                    endpoints: p.endpoints.join(", ") || "—",
                    os: p.os || "—",
                  })}
                  side="top"
                >
                  <span className="truncate text-body font-medium text-foreground">{p.name}</span>
                </Hint>
                {p.endpoints[0] ? (
                  <span className="truncate font-mono text-label text-muted-foreground">
                    {p.endpoints[0]}
                  </span>
                ) : null}
              </div>

              {p.connected ? (
                <span className="inline-flex shrink-0 items-center gap-1 text-label text-success-ink">
                  <CheckCircle2Icon className="size-3.5" />
                  {_t("discover.connected")}
                  {p.rttMs > 0 ? ` · ${p.rttMs}ms` : ""}
                </span>
              ) : p.alreadyTrusted ? (
                <span className="shrink-0 text-label text-muted-foreground">
                  {_t("discover.trusted")}
                </span>
              ) : p.endpoints[0] ? (
                <div className="flex shrink-0 items-center gap-2">
                  <Input
                    disabled={cleanNode !== "local"}
                    value={pinByPeer[p.nodeId] ?? ""}
                    onChange={(e) =>
                      setPinByPeer((prev) => ({ ...prev, [p.nodeId]: e.target.value }))
                    }
                    placeholder={_t("discover.pinPlaceholder")}
                    className="h-8 w-28 font-mono text-label"
                  />
                  <Button
                    type="button"
                    size="sm"
                    disabled={cleanNode !== "local" || !(pinByPeer[p.nodeId] ?? "").trim()}
                    onClick={() =>
                      void handlePairDiscovered(p.endpoints[0]!, p.spkiFingerprint, p.nodeId)
                    }
                  >
                    {_t("discover.pairBtn")}
                  </Button>
                </div>
              ) : null}
            </SettingsRow>
          ))
        )}

        <SettingsRow>
          <div className="flex shrink-0 items-center gap-1.5">
            <span className="text-body text-foreground">{_t("direct.label")}</span>
            <Hint label={_t("direct.hint")} side="top">
              <span className="grid size-5 place-items-center rounded text-muted-foreground hover:text-foreground">
                <InfoIcon className="size-3.5" />
              </span>
            </Hint>
          </div>
          <div className="flex min-w-0 flex-1 items-center justify-end gap-2">
            <Input
              disabled={cleanNode !== "local"}
              value={ticketInput}
              onChange={(e) => setTicketInput(e.target.value)}
              placeholder={_t("direct.placeholder")}
              className="h-8 max-w-sm flex-1 font-mono text-label"
            />
            <Button
              type="button"
              size="sm"
              disabled={cleanNode !== "local" || !ticketInput.trim()}
              onClick={() => void handleConnectTicket()}
            >
              <LinkIcon />
              {_t("direct.connectBtn")}
            </Button>
          </div>
        </SettingsRow>

        <LanAdvancedSection
          snap={snap}
          pubHostInput={pubHostInput}
          pubHostDirty={pubHostDirty}
          showAdvanced={showAdvanced}
          readOnly={cleanNode !== "local"}
          onToggleAdvanced={() => setShowAdvanced((v) => !v)}
          onPubHostChange={(val) => {
            setPubHostDirty(true)
            setPubHostInput(val)
          }}
          onPubHostCommit={() => void updateCfg({ pubHost: pubHostInput.trim() })}
          onUpdateCfg={(patch) => void updateCfg(patch)}
        />
      </SettingsCard>
    </div>
  )
}

export function LoomNetLanStandalonePage() {
  const ctx = useWorkbench()
  const rawNodeId = ctx.backend?.nodeId || "local"
  return <LoomNetLanPanel targetNodeId={rawNodeId} onFleetChanged={() => {}} />
}

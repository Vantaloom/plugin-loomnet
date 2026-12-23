import * as React from "react"
import {
  CheckIcon,
  ChevronRightIcon,
  CopyIcon,
  InfoIcon,
  KeyRoundIcon,
  LinkIcon,
  NetworkIcon,
  RefreshCwIcon,
} from "lucide-react"
import { useContributions, useWorkbench } from "@vantaloom/workbench-kernel"

import { Button } from "@vantaloom/ui/components/button"
import { Input } from "@vantaloom/ui/components/input"
import { toast } from "@vantaloom/ui/components/sonner"
import { cn } from "@vantaloom/ui/lib/utils"

import { Hint } from "@vantaloom/plugin-sdk/shared/hint"
import { useT, useTranslateLabel } from "@vantaloom/plugin-sdk/shared/i18n"

import {
  LOOMNET_TRANSPORT_PANELS,
  type LoomnetTransportPanelEntry,
  SettingsCard,
} from "../../../ui/transport-panels"

import { useLoomnet, useLoomnetValue } from "./api"
import { DirectionalLinksCard } from "./directional-links-card"
import { NS } from "./i18n"
import { PeerRouteRow } from "./peer-route-row"

function SettingsRow({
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

export function LoomNetSettingsPage() {
  const ctx = useWorkbench()
  const rawNodeId = ctx.backend?.nodeId || "local"
  const targetNodeId = ctx.backend?.normalizeNodeId
    ? ctx.backend.normalizeNodeId(rawNodeId)
    : rawNodeId.trim() || "local"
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
  const translateLabel = useTranslateLabel()
  const transportPanels = useContributions<LoomnetTransportPanelEntry>(LOOMNET_TRANSPORT_PANELS)

  const selfNode = snap?.machines.find((m) => m.isSelf)
  const peerNodes = React.useMemo(
    () => (snap?.machines ?? []).filter((m) => !m.isSelf),
    [snap?.machines]
  )

  const [nameInput, setNameInput] = React.useState(selfNode?.name ?? "")
  const [nameDirty, setNameDirty] = React.useState(false)
  const [copiedSpki, setCopiedSpki] = React.useState(false)
  const [showAdvancedSelf, setShowAdvancedSelf] = React.useState(false)
  const [probing, setProbing] = React.useState(false)
  const [expandedPeer, setExpandedPeer] = React.useState<string | null>(null)
  const [activeTransportTab, setActiveTransportTab] = React.useState<string>("")
  const [mintedTicket, setMintedTicket] = React.useState("")
  const [pasteTicket, setPasteTicket] = React.useState("")
  const [connectingTicket, setConnectingTicket] = React.useState(false)

  React.useEffect(() => {
    if (!nameDirty && selfNode?.name) {
      setNameInput(selfNode.name)
    }
  }, [nameDirty, selfNode?.name])

  React.useEffect(() => {
    if (transportPanels.length > 0 && !transportPanels.some((p) => p.id === activeTransportTab)) {
      setActiveTransportTab(transportPanels[0]!.id)
    }
  }, [activeTransportTab, transportPanels])

  React.useEffect(() => {
    if (!svc || peerNodes.length === 0) return
    const timer = window.setInterval(() => {
      void svc.refresh(targetNodeId)
    }, 2000)
    return () => window.clearInterval(timer)
  }, [peerNodes.length, svc, targetNodeId])

  const reportErr = (err: unknown) => {
    toast.error(_t("toast.error", { error: err instanceof Error ? err.message : String(err) }))
  }

  const commitNameIfChanged = async () => {
    const trimmed = nameInput.trim()
    if (!svc || !nameDirty || !trimmed || trimmed === selfNode?.name) {
      setNameDirty(false)
      if (!trimmed && selfNode?.name) setNameInput(selfNode.name)
      return
    }
    try {
      await svc.updateSelfProfile(trimmed, selfNode?.role ?? "", targetNodeId)
      setNameDirty(false)
      toast.success(_t("toast.saved"))
    } catch (err) {
      reportErr(err)
    }
  }

  const spki = selfNode?.spkiFingerprint || snap?.hub?.spkiFingerprint || ""
  const canonicalId = selfNode?.canonicalId || snap?.hub?.machineId || "local"

  const handleCopySpki = async () => {
    if (!spki) return
    await navigator.clipboard.writeText(spki)
    setCopiedSpki(true)
    toast.success(_t("identity.copied"))
    setTimeout(() => setCopiedSpki(false), 1500)
  }

  const handleProbeAll = async () => {
    if (!svc || probing) return
    setProbing(true)
    try {
      await svc.probeRoutes("", targetNodeId)
    } catch (err) {
      reportErr(err)
    } finally {
      setProbing(false)
    }
  }

  const handleMintTicket = async () => {
    if (!svc) return
    try {
      const tk = await svc.generatePairingTicket("", targetNodeId)
      setMintedTicket(tk)
      await navigator.clipboard.writeText(tk).catch(() => {})
      toast.success(_t("toast.ticketCopied"))
    } catch (err) {
      reportErr(err)
    }
  }

  const handleConnectTicket = async () => {
    if (!svc || !pasteTicket.trim() || connectingTicket) return
    setConnectingTicket(true)
    try {
      await svc.connectPeerTicket(pasteTicket.trim(), "", targetNodeId)
      setPasteTicket("")
      toast.success(_t("toast.paired"))
    } catch (err) {
      reportErr(err)
    } finally {
      setConnectingTicket(false)
    }
  }

  const activePanel = transportPanels.find((p) => p.id === activeTransportTab) ?? transportPanels[0]

  return (
    <div className="flex flex-col gap-6">
      <SettingsCard title={_t("identity.title")}>
        <SettingsRow>
          <div className="flex items-center gap-1.5">
            <span className="text-body text-foreground">{_t("identity.name")}</span>
            <Hint
              label={_t("identity.techHint", {
                nodeId: canonicalId,
                spki: spki ? `${spki.slice(0, 16)}…` : "—",
              })}
              side="top"
            >
              <span className="grid size-5 place-items-center rounded text-muted-foreground hover:text-foreground">
                <InfoIcon className="size-3.5" />
              </span>
            </Hint>
          </div>

          <Input
            value={nameInput}
            aria-label={_t("identity.name")}
            onChange={(e) => {
              setNameDirty(true)
              setNameInput(e.target.value)
            }}
            onBlur={() => void commitNameIfChanged()}
            onKeyDown={(e) => {
              if (e.key === "Enter") e.currentTarget.blur()
            }}
            className="h-8 w-64 text-body"
          />
        </SettingsRow>

        <div className="flex flex-col">
          <button
            type="button"
            aria-expanded={showAdvancedSelf}
            onClick={() => setShowAdvancedSelf((v) => !v)}
            className="flex h-10 w-full items-center gap-2 px-4 text-left text-label text-muted-foreground transition-colors hover:bg-foreground/[0.025] hover:text-foreground"
          >
            <ChevronRightIcon className="vtl-disclosure size-3.5 shrink-0" data-open={showAdvancedSelf} />
            <span>{_t("identity.advancedToggle")}</span>
          </button>

          {showAdvancedSelf ? (
            <div className="flex flex-col border-t border-border bg-foreground/[0.015]">
              <SettingsRow>
                <span className="text-body text-foreground">{_t("identity.nodeId")}</span>
                <span className="font-mono text-label text-muted-foreground">{canonicalId}</span>
              </SettingsRow>

              <SettingsRow>
                <span className="text-body text-foreground">{_t("identity.spki")}</span>
                <div className="flex min-w-0 items-center gap-2">
                  <span className="truncate font-mono text-label text-muted-foreground">
                    {spki ? `${spki.slice(0, 16)}…${spki.slice(-12)}` : "—"}
                  </span>
                  <Hint label={copiedSpki ? _t("identity.copied") : _t("identity.copySpki")} side="top">
                    <button
                      type="button"
                      aria-label={_t("identity.copySpki")}
                      disabled={!spki}
                      onClick={() => void handleCopySpki()}
                      className="vtl-press grid size-7 shrink-0 place-items-center rounded-md text-muted-foreground transition-colors hover:bg-foreground/[0.06] hover:text-foreground disabled:opacity-40"
                    >
                      {copiedSpki ? (
                        <CheckIcon className="vtl-pop-in size-3.5 text-success-ink" />
                      ) : (
                        <CopyIcon className="size-3.5" />
                      )}
                    </button>
                  </Hint>
                </div>
              </SettingsRow>

              <SettingsRow>
                <div className="flex shrink-0 items-center gap-1.5">
                  <span className="text-body text-foreground">{_t("ticket.selfLabel")}</span>
                  <Hint label={_t("ticket.selfHint")} side="top">
                    <span className="grid size-5 place-items-center rounded text-muted-foreground hover:text-foreground">
                      <InfoIcon className="size-3.5" />
                    </span>
                  </Hint>
                </div>
                <div className="flex w-92 max-w-full min-w-0 items-center justify-end gap-2">
                  <Input
                    readOnly
                    value={mintedTicket}
                    placeholder={_t("ticket.selfPlaceholder")}
                    className="h-8 min-w-0 flex-1 font-mono text-label"
                  />
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="w-26 shrink-0"
                    onClick={() => void handleMintTicket()}
                  >
                    <KeyRoundIcon />
                    {mintedTicket ? _t("ticket.regenerate") : _t("ticket.generate")}
                  </Button>
                </div>
              </SettingsRow>

              <SettingsRow>
                <span className="shrink-0 text-body text-foreground">{_t("ticket.peerLabel")}</span>
                <div className="flex w-92 max-w-full min-w-0 items-center justify-end gap-2">
                  <Input
                    value={pasteTicket}
                    onChange={(e) => setPasteTicket(e.target.value)}
                    placeholder={_t("ticket.placeholder")}
                    className="h-8 min-w-0 flex-1 font-mono text-label"
                  />
                  <Button
                    type="button"
                    size="sm"
                    className="w-26 shrink-0"
                    disabled={!pasteTicket.trim() || connectingTicket}
                    onClick={() => void handleConnectTicket()}
                  >
                    <LinkIcon />
                    {_t("ticket.connect")}
                  </Button>
                </div>
              </SettingsRow>
            </div>
          ) : null}
        </div>
      </SettingsCard>

      <DirectionalLinksCard targetNodeId={targetNodeId} />

      <SettingsCard
        title={_t("fleet.title")}
        meta={
          peerNodes.length > 0 ? (
            <span className="truncate font-mono text-label text-muted-foreground">{peerNodes.length}</span>
          ) : undefined
        }
        action={
          peerNodes.length > 0 ? (
            <Button
              type="button"
              variant="ghost"
              size="xs"
              disabled={probing}
              onClick={() => void handleProbeAll()}
            >
              <RefreshCwIcon className={cn(probing && "animate-spin")} />
              {_t("fleet.probeAll")}
            </Button>
          ) : null
        }
      >
        {peerNodes.length === 0 ? (
          <SettingsRow className="justify-center text-body text-muted-foreground">
            {_t("fleet.empty")}
          </SettingsRow>
        ) : (
          peerNodes.map((peer) => (
            <PeerRouteRow
              key={peer.id}
              peer={peer}
              allPeers={peerNodes}
              expanded={expandedPeer === peer.id}
              onToggleExpand={() => setExpandedPeer((cur) => (cur === peer.id ? null : peer.id))}
              onChangePref={async (pref) => {
                if (!svc) return
                try {
                  await svc.setRoutePreference(peer.id, pref, targetNodeId)
                  toast.success(_t("toast.routeSaved"))
                } catch (err) {
                  reportErr(err)
                }
              }}
              onToggleIsolate={async () => {
                if (!svc) return
                try {
                  await svc.setIsolation(peer.id, !peer.isolated, targetNodeId)
                } catch (err) {
                  reportErr(err)
                }
              }}
              onRemove={async () => {
                if (!svc) return
                try {
                  await svc.removePeer(peer.id, targetNodeId)
                } catch (err) {
                  reportErr(err)
                }
              }}
            />
          ))
        )}
      </SettingsCard>

      {transportPanels.length > 0 ? (
        <div className="flex flex-col gap-3">
          <div className="flex items-center justify-between gap-3 px-1">
            <span className="text-body font-semibold text-foreground">
              {_t("transports.sectionLabel")}
            </span>
            {transportPanels.length > 1 ? (
              <div className="inline-flex items-center rounded-lg border border-border bg-muted/50 p-0.5">
                {transportPanels.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => setActiveTransportTab(p.id)}
                    className={cn(
                      "flex h-7 items-center gap-1.5 rounded-md px-3 text-label transition-colors",
                      activePanel?.id === p.id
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

          {activePanel
            ? activePanel.render({
                targetNodeId,
                onFleetChanged: () => {
                  if (svc) void svc.refresh(targetNodeId)
                },
              })
            : null}
        </div>
      ) : null}
    </div>
  )
}

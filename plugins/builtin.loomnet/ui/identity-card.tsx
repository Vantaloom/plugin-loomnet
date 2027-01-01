import * as React from "react"
import { CheckIcon, CopyIcon, InfoIcon, KeyRoundIcon, LinkIcon } from "lucide-react"
import type { HostEnvironmentSnapshot, LoomNetSnapshot } from "@vantaloom/contracts"

import { Button } from "@vantaloom/ui/components/button"
import { Input } from "@vantaloom/ui/components/input"
import { toast } from "@vantaloom/ui/components/sonner"
import { cn } from "@vantaloom/ui/lib/utils"

import { Hint } from "@vantaloom/plugin-sdk/shared/hint"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { problemText } from "../../../ui/reason"
import { SettingsCard } from "../../../ui/transport-panels"
import { useLoomnet } from "./api"
import { NS } from "./i18n"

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

function HostDetails({ targetNodeId, os }: { targetNodeId: string; os: string }) {
  const _t = useT(NS)
  const svc = useLoomnet()
  const [host, setHost] = React.useState<HostEnvironmentSnapshot>()
  const [error, setError] = React.useState("")

  React.useEffect(() => {
    if (!svc) return
    const controller = new AbortController()
    const { signal } = controller
    svc.hostEnvironment(targetNodeId, signal).then(
      (snapshot) => {
        if (!signal.aborted) setHost(snapshot)
      },
      (err) => {
        if (!signal.aborted) setError(problemText(err instanceof Error ? err.message : String(err)))
      }
    )
    return () => controller.abort()
  }, [svc, targetNodeId])

  if (error) return <SettingsRow className="text-label text-destructive">{error}</SettingsRow>
  if (!host) return null
  const rows = [
    [_t("identity.system"), [os, host.version].filter(Boolean).join(" · ")],
    [_t("identity.user"), host.systemUser],
    [_t("identity.home"), host.homeDir],
    [_t("identity.root"), host.storageRoot],
    [_t("identity.command"), host.pathRegistered ? _t("identity.registered") : _t("identity.unregistered")],
    [_t("identity.autostart"), host.autostartEnabled ? _t("identity.enabled") : _t("identity.disabled")],
  ]
  return (
    <>
      {os.startsWith("linux/") && (
        <div className="space-y-1 border-b border-border px-4 py-3 text-label text-muted-foreground">
          <p>{_t("identity.linuxAccount")}</p>
          <p>{_t("identity.linuxMigration")}</p>
        </div>
      )}
      {rows.map(([label, value]) => (
        <SettingsRow key={label}>
          <span className="shrink-0 text-body text-foreground">{label}</span>
          <span className="select-text break-all text-right font-mono text-label text-muted-foreground">
            {value || _t("identity.unavailable")}
          </span>
        </SettingsRow>
      ))}
    </>
  )
}

/** 这台电脑的名字、身份和直连票据。 */
export function IdentityCard({ targetNodeId, snap }: { targetNodeId: string; snap: LoomNetSnapshot | null }) {
  const _t = useT(NS)
  const svc = useLoomnet()
  const selfNode = snap?.machines.find((m) => m.isSelf)
  const [nameInput, setNameInput] = React.useState(selfNode?.name ?? "")
  const [nameDirty, setNameDirty] = React.useState(false)
  const [copiedSpki, setCopiedSpki] = React.useState(false)
  const [mintedTicket, setMintedTicket] = React.useState("")
  const [pasteTicket, setPasteTicket] = React.useState("")
  const [connectingTicket, setConnectingTicket] = React.useState(false)

  React.useEffect(() => {
    if (!nameDirty && selfNode?.name) setNameInput(selfNode.name)
  }, [nameDirty, selfNode?.name])

  const reportErr = (err: unknown) => {
    toast.error(_t("toast.error", { error: problemText(err instanceof Error ? err.message : String(err)) }))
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
  const canonicalId = selfNode?.canonicalId || snap?.resource?.nodeId || "local"

  const handleCopySpki = async () => {
    if (!spki) return
    await navigator.clipboard.writeText(spki)
    setCopiedSpki(true)
    toast.success(_t("identity.copied"))
    setTimeout(() => setCopiedSpki(false), 1500)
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

  return (
    <SettingsCard title={_t("identity.title")}>
      <SettingsRow>
        <span className="text-body text-foreground">{_t("identity.name")}</span>
        <Input
          value={nameInput}
          disabled={targetNodeId !== "local"}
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

      {selfNode && <HostDetails key={targetNodeId} targetNodeId={targetNodeId} os={selfNode.os} />}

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
        <div className="flex w-102 max-w-full min-w-0 items-center justify-end gap-2">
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
            className="w-36 shrink-0"
            disabled={targetNodeId !== "local"}
            onClick={() => void handleMintTicket()}
          >
            <KeyRoundIcon />
            {mintedTicket ? _t("ticket.regenerate") : _t("ticket.generate")}
          </Button>
        </div>
      </SettingsRow>

      <SettingsRow>
        <span className="shrink-0 text-body text-foreground">{_t("ticket.peerLabel")}</span>
        <div className="flex w-102 max-w-full min-w-0 items-center justify-end gap-2">
          <Input
            value={pasteTicket}
            onChange={(e) => setPasteTicket(e.target.value)}
            disabled={targetNodeId !== "local"}
            placeholder={_t("ticket.placeholder")}
            className="h-8 min-w-0 flex-1 font-mono text-label"
          />
          <Button
            type="button"
            size="sm"
            className="w-36 shrink-0"
            disabled={targetNodeId !== "local" || !pasteTicket.trim() || connectingTicket}
            onClick={() => void handleConnectTicket()}
          >
            <LinkIcon />
            {_t("ticket.connect")}
          </Button>
        </div>
      </SettingsRow>
    </SettingsCard>
  )
}

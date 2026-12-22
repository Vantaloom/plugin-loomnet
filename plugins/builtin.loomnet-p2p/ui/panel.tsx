import * as React from "react"
import { create } from "@bufbuild/protobuf"
import {
  AcceptP2pOfferCapsuleRequestSchema,
  CommandMetaSchema,
  CompleteP2pHandshakeRequestSchema,
  CreateP2pOfferCapsuleRequestSchema,
  GetP2pSnapshotRequestSchema,
  LoomNetP2pService,
  NatBehaviorClass,
  NodeTargetSchema,
  type P2pSnapshot,
  P2pTransportConfigSchema,
  ProbeNatProfileRequestSchema,
  UpdateP2pConfigRequestSchema,
} from "@vantaloom/contracts"
import { useWorkbench } from "@vantaloom/workbench-kernel"

import { toast } from "@vantaloom/ui/components/sonner"
import { cn } from "@vantaloom/ui/lib/utils"

import { SettingsCard, type LoomnetTransportPanelProps } from "../../../ui/transport-panels"
import { Hint } from "@vantaloom/plugin-sdk/shared/hint"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { NS } from "./i18n"
import { P2pAdvancedSection } from "./p2p-advanced-section"
import { P2pPairingSteps } from "./p2p-pairing-steps"


export function LoomNetP2pPanel({ targetNodeId, onFleetChanged }: LoomnetTransportPanelProps) {
  const _t = useT(NS)
  const ctx = useWorkbench()
  const cleanNode = ctx.backend?.normalizeNodeId
    ? ctx.backend.normalizeNodeId(targetNodeId)
    : targetNodeId.trim() || "local"

  const [snap, setSnap] = React.useState<P2pSnapshot | null>(null)
  const [probing, setProbing] = React.useState(false)
  const [savingCfg, setSavingCfg] = React.useState(false)
  const [mode, setMode] = React.useState<"initiator" | "responder">("initiator")
  const [offerSessionId, setOfferSessionId] = React.useState("")
  const [myOffer, setMyOffer] = React.useState("")
  const [peerAnswerInput, setPeerAnswerInput] = React.useState("")
  const [peerOfferInput, setPeerOfferInput] = React.useState("")
  const [acceptedPeerName, setAcceptedPeerName] = React.useState("")
  const [myAnswer, setMyAnswer] = React.useState("")
  const [punching, setPunching] = React.useState(false)
  const [showAdvanced, setShowAdvanced] = React.useState(false)

  const rpc = React.useCallback(() => ctx.backend.transport.client(LoomNetP2pService), [ctx])
  const headers = React.useMemo(
    () => (cleanNode === "local" ? undefined : { "X-Vantaloom-Node-Id": cleanNode }),
    [cleanNode]
  )
  const cmdMeta = React.useCallback(
    () =>
      create(CommandMetaSchema, {
        commandId: `cmd-p2p-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        targetNodeId: cleanNode,
      }),
    [cleanNode]
  )

  const pull = React.useCallback(async () => {
    try {
      const res = await rpc().getP2pSnapshot(
        create(GetP2pSnapshotRequestSchema, {
          target: create(NodeTargetSchema, { nodeId: cleanNode }),
        }),
        { headers }
      )
      if (res.snapshot) setSnap(res.snapshot)
    } catch {
      // Plugin starting up
    }
  }, [cleanNode, headers, rpc])

  React.useEffect(() => {
    void pull()
  }, [pull])

  const reportErr = (err: unknown) => {
    toast.error(_t("toast.error", { error: err instanceof Error ? err.message : String(err) }))
  }

  const handleProbeNat = async () => {
    setProbing(true)
    try {
      const res = await rpc().probeNatProfile(
        create(ProbeNatProfileRequestSchema, { meta: cmdMeta() }),
        { headers }
      )
      if (res.snapshot) setSnap(res.snapshot)
    } catch (err) {
      reportErr(err)
    } finally {
      setProbing(false)
    }
  }

  const handleCreateOffer = async () => {
    try {
      const res = await rpc().createP2pOfferCapsule(
        create(CreateP2pOfferCapsuleRequestSchema, { meta: cmdMeta() }),
        { headers }
      )
      setOfferSessionId(res.sessionId)
      setMyOffer(res.offerCapsule)
      await navigator.clipboard.writeText(res.offerCapsule).catch(() => {})
      toast.success(_t("toast.offerCopied"))
      void pull()
    } catch (err) {
      reportErr(err)
    }
  }

  const handleCompleteHandshake = async () => {
    if (!peerAnswerInput.trim() || punching) return
    setPunching(true)
    try {
      const res = await rpc().completeP2pHandshake(
        create(CompleteP2pHandshakeRequestSchema, {
          meta: cmdMeta(),
          sessionId: offerSessionId,
          answerCapsule: peerAnswerInput.trim(),
        }),
        { headers }
      )
      if (res.snapshot) setSnap(res.snapshot)
      if (!res.connected) throw new Error(res.errorMessage)
      setMyOffer("")
      setPeerAnswerInput("")
      toast.success(_t("toast.connected", { rtt: String(res.rttMs) }))
      onFleetChanged()
    } catch (err) {
      reportErr(err)
    } finally {
      setPunching(false)
    }
  }

  const handleAcceptOffer = async () => {
    if (!peerOfferInput.trim()) return
    try {
      const res = await rpc().acceptP2pOfferCapsule(
        create(AcceptP2pOfferCapsuleRequestSchema, {
          meta: cmdMeta(),
          offerCapsule: peerOfferInput.trim(),
        }),
        { headers }
      )
      if (res.snapshot) setSnap(res.snapshot)
      setAcceptedPeerName(res.peerName || res.peerNodeId || "Peer")
      setMyAnswer(res.answerCapsule)
      await navigator.clipboard.writeText(res.answerCapsule).catch(() => {})
      toast.success(_t("toast.answerCopied"))
      setTimeout(() => {
        void pull()
        onFleetChanged()
      }, 1500)
    } catch (err) {
      reportErr(err)
    }
  }

  const updateCfg = async (
    patch: Partial<{
      enabled: boolean
      autoMesh: boolean
      birthday: boolean
      stunServers: string[]
    }>
  ) => {
    const cur = snap?.config
    setSavingCfg(true)
    try {
      const res = await rpc().updateP2pConfig(
        create(UpdateP2pConfigRequestSchema, {
          meta: cmdMeta(),
          config: create(P2pTransportConfigSchema, {
            enabled: patch.enabled ?? cur?.enabled ?? true,
            listenPort: cur?.listenPort ?? 0,
            stunServers: patch.stunServers ?? cur?.stunServers ?? [],
            enableIpv6: cur?.enableIpv6 ?? true,
            enableBirthdayParadox: patch.birthday ?? cur?.enableBirthdayParadox ?? true,
            birthdaySocketBudget: cur?.birthdaySocketBudget ?? 24,
            autoMeshDirectUpgrade: patch.autoMesh ?? cur?.autoMeshDirectUpgrade ?? true,
            initialMaxPacketSize: cur?.initialMaxPacketSize ?? 1250,
          }),
        }),
        { headers }
      )
      if (res.snapshot) setSnap(res.snapshot)
      toast.success(_t("toast.saved"))
      onFleetChanged()
    } catch (err) {
      reportErr(err)
      throw err
    } finally {
      setSavingCfg(false)
    }
  }

  const nat = snap?.natProfile
  const mappedEndpoint =
    nat?.mappedIpv4 && nat.mappedPort > 0 ? `${nat.mappedIpv4}:${nat.mappedPort}` : "—"
  const natBehavior = nat?.behavior ?? NatBehaviorClass.UNSPECIFIED
  const isProbingNat = !nat?.behaviorLabel || natBehavior === NatBehaviorClass.UNSPECIFIED
  const isBlockedNat = natBehavior === NatBehaviorClass.UDP_BLOCKED
  const isHardNat = natBehavior === NatBehaviorClass.HARD_SYMMETRIC
  const natBadgeText = isProbingNat
    ? _t("nat.badgeProbing")
    : isBlockedNat
      ? _t("nat.badgeBlocked")
      : isHardNat
        ? _t("nat.badgeHard")
        : _t("nat.badgeEasy")
  const natBadgeTone = isProbingNat
    ? "bg-muted text-muted-foreground"
    : isBlockedNat || isHardNat
      ? "bg-warning/10 text-warning-ink"
      : "bg-success/10 text-success-ink"
  const natDotTone = isProbingNat
    ? "bg-muted-foreground/60"
    : isBlockedNat || isHardNat
      ? "bg-warning"
      : "bg-success"
  const natHintText = _t("nat.hintDetail", {
    label: nat?.behaviorLabel || "—",
    endpoint: mappedEndpoint,
    ipv6: nat?.ipv6GuaAvailable ? _t("nat.ipv6Yes") : _t("nat.ipv6No"),
  })

  return (
    <div className="flex flex-col gap-4">
      <SettingsCard
        title={_t("wizard.title")}
        meta={
          <Hint label={natHintText} side="top">
            <span
              className={cn(
                "inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-caption",
                natBadgeTone
              )}
            >
              <span className={cn("size-1.5 rounded-full", natDotTone)} />
              {natBadgeText}
            </span>
          </Hint>
        }
        action={
          <div className="inline-flex items-center rounded-lg border border-border bg-muted/50 p-0.5">
            <button
              type="button"
              onClick={() => setMode("initiator")}
              className={cn(
                "h-6 rounded-md px-2.5 text-label transition-colors",
                mode === "initiator"
                  ? "bg-background font-medium text-foreground shadow-xs"
                  : "text-muted-foreground hover:text-foreground"
              )}
            >
              {_t("wizard.modeInitiator")}
            </button>
            <button
              type="button"
              onClick={() => setMode("responder")}
              className={cn(
                "h-6 rounded-md px-2.5 text-label transition-colors",
                mode === "responder"
                  ? "bg-background font-medium text-foreground shadow-xs"
                  : "text-muted-foreground hover:text-foreground"
              )}
            >
              {_t("wizard.modeResponder")}
            </button>
          </div>
        }
      >
        <P2pPairingSteps
          mode={mode}
          myOffer={myOffer}
          peerAnswerInput={peerAnswerInput}
          peerOfferInput={peerOfferInput}
          acceptedPeerName={acceptedPeerName}
          myAnswer={myAnswer}
          punching={punching}
          onCreateOffer={() => void handleCreateOffer()}
          onPeerAnswerChange={setPeerAnswerInput}
          onCompleteHandshake={() => void handleCompleteHandshake()}
          onResetInitiator={() => {
            setMyOffer("")
            setPeerAnswerInput("")
          }}
          onPeerOfferChange={setPeerOfferInput}
          onAcceptOffer={() => void handleAcceptOffer()}
          onResetResponder={() => {
            setMyAnswer("")
            setPeerOfferInput("")
          }}
        />

        <P2pAdvancedSection
          snap={snap}
          mappedEndpoint={mappedEndpoint}
          probing={probing}
          savingCfg={savingCfg}
          showAdvanced={showAdvanced}
          onToggleAdvanced={() => setShowAdvanced((v) => !v)}
          onProbeNat={() => void handleProbeNat()}
          onUpdateCfg={updateCfg}
        />
      </SettingsCard>
    </div>
  )
}

export function LoomNetP2pStandalonePage() {
  const ctx = useWorkbench()
  const rawNodeId = ctx.backend?.nodeId || "local"
  return <LoomNetP2pPanel targetNodeId={rawNodeId} onFleetChanged={() => {}} />
}

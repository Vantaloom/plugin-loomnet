import * as React from "react"
import { CheckCircle2Icon, CheckIcon, CopyIcon, KeyRoundIcon, ZapIcon } from "lucide-react"

import { Button } from "@vantaloom/ui/components/button"
import { Input } from "@vantaloom/ui/components/input"
import { toast } from "@vantaloom/ui/components/sonner"

import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { NS } from "./i18n"
import { P2pSettingsRow } from "./p2p-advanced-section"

function StepBadge({ num, done }: { num: 1 | 2; done?: boolean }) {
  if (done) {
    return (
      <span className="grid size-5 shrink-0 place-items-center rounded-full bg-success/15 text-success-ink">
        <CheckCircle2Icon className="size-3.5" />
      </span>
    )
  }
  return (
    <span className="grid size-5 shrink-0 place-items-center rounded-full bg-foreground/[0.08] font-mono text-caption font-semibold text-foreground">
      {num}
    </span>
  )
}

export function P2pPairingSteps({
  mode,
  myOffer,
  peerAnswerInput,
  peerOfferInput,
  acceptedPeerName,
  myAnswer,
  punching,
  onCreateOffer,
  onPeerAnswerChange,
  onCompleteHandshake,
  onResetInitiator,
  onPeerOfferChange,
  onAcceptOffer,
  onResetResponder,
}: {
  mode: "initiator" | "responder"
  myOffer: string
  peerAnswerInput: string
  peerOfferInput: string
  acceptedPeerName: string
  myAnswer: string
  punching: boolean
  onCreateOffer: () => void
  onPeerAnswerChange: (val: string) => void
  onCompleteHandshake: () => void
  onResetInitiator: () => void
  onPeerOfferChange: (val: string) => void
  onAcceptOffer: () => void
  onResetResponder: () => void
}) {
  const _t = useT(NS)
  const [copiedOffer, setCopiedOffer] = React.useState(false)
  const [copiedAnswer, setCopiedAnswer] = React.useState(false)

  if (mode === "initiator") {
    if (!myOffer) {
      return (
        <>
          <P2pSettingsRow>
            <div className="flex items-center gap-2.5">
              <StepBadge num={1} />
              <span className="text-body text-foreground">{_t("wizard.initStep1Title")}</span>
            </div>
            <Button type="button" size="sm" onClick={onCreateOffer}>
              <KeyRoundIcon />
              {_t("wizard.initStep1Btn")}
            </Button>
          </P2pSettingsRow>
          <P2pSettingsRow className="text-muted-foreground">
            <div className="flex items-center gap-2.5 opacity-60">
              <StepBadge num={2} />
              <span className="text-body">{_t("wizard.initStep2Waiting")}</span>
            </div>
          </P2pSettingsRow>
        </>
      )
    }

    return (
      <>
        <P2pSettingsRow className="bg-success/[0.04]">
          <div className="flex min-w-0 items-center gap-2.5">
            <StepBadge num={1} done />
            <span className="truncate text-body text-foreground">{_t("wizard.initStep1Done")}</span>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <Button
              type="button"
              variant="outline"
              size="xs"
              onClick={() => {
                void navigator.clipboard.writeText(myOffer)
                setCopiedOffer(true)
                toast.success(_t("toast.offerCopied"))
                setTimeout(() => setCopiedOffer(false), 1200)
              }}
            >
              {copiedOffer ? <CheckIcon className="vtl-pop-in text-success-ink" /> : <CopyIcon />}
              {_t("wizard.copyAgain")}
            </Button>
            <Button type="button" variant="ghost" size="xs" onClick={onResetInitiator}>
              {_t("wizard.resetStep")}
            </Button>
          </div>
        </P2pSettingsRow>

        <P2pSettingsRow>
          <div className="flex shrink-0 items-center gap-2.5">
            <StepBadge num={2} />
            <span className="text-body font-medium text-foreground">
              {_t("wizard.initStep2Title")}
            </span>
          </div>
          <div className="flex min-w-0 flex-1 items-center justify-end gap-2">
            <Input
              autoFocus
              value={peerAnswerInput}
              onChange={(e) => onPeerAnswerChange(e.target.value)}
              placeholder={_t("wizard.initStep2Placeholder")}
              className="h-8 max-w-sm flex-1 font-mono text-label"
            />
            <Button
              type="button"
              size="sm"
              disabled={!peerAnswerInput.trim() || punching}
              onClick={onCompleteHandshake}
            >
              <ZapIcon />
              {punching ? _t("wizard.punching") : _t("wizard.initStep2Btn")}
            </Button>
          </div>
        </P2pSettingsRow>
      </>
    )
  }

  if (!myAnswer) {
    return (
      <>
        <P2pSettingsRow>
          <div className="flex shrink-0 items-center gap-2.5">
            <StepBadge num={1} />
            <span className="text-body text-foreground">{_t("wizard.respStep1Title")}</span>
          </div>
          <div className="flex min-w-0 flex-1 items-center justify-end gap-2">
            <Input
              value={peerOfferInput}
              onChange={(e) => onPeerOfferChange(e.target.value)}
              placeholder={_t("wizard.respStep1Placeholder")}
              className="h-8 max-w-sm flex-1 font-mono text-label"
            />
            <Button
              type="button"
              size="sm"
              disabled={!peerOfferInput.trim()}
              onClick={onAcceptOffer}
            >
              <ZapIcon />
              {_t("wizard.respStep1Btn")}
            </Button>
          </div>
        </P2pSettingsRow>
        <P2pSettingsRow className="text-muted-foreground">
          <div className="flex items-center gap-2.5 opacity-60">
            <StepBadge num={2} />
            <span className="text-body">{_t("wizard.respStep2Waiting")}</span>
          </div>
        </P2pSettingsRow>
      </>
    )
  }

  return (
    <>
      <P2pSettingsRow className="bg-success/[0.04]">
        <div className="flex min-w-0 items-center gap-2.5">
          <StepBadge num={1} done />
          <span className="truncate text-body text-foreground">
            {_t("wizard.respStep1Done", { peer: acceptedPeerName })}
          </span>
        </div>
        <Button type="button" variant="ghost" size="xs" onClick={onResetResponder}>
          {_t("wizard.resetStep")}
        </Button>
      </P2pSettingsRow>

      <P2pSettingsRow>
        <div className="flex items-center gap-2.5">
          <StepBadge num={2} />
          <span className="text-body font-medium text-foreground">{_t("wizard.respStep2Title")}</span>
        </div>
        <Button
          type="button"
          size="sm"
          onClick={() => {
            void navigator.clipboard.writeText(myAnswer)
            setCopiedAnswer(true)
            toast.success(_t("toast.answerCopied"))
            setTimeout(() => setCopiedAnswer(false), 1200)
          }}
        >
          {copiedAnswer ? <CheckIcon className="vtl-pop-in" /> : <CopyIcon />}
          {_t("wizard.copyAnswerBtn")}
        </Button>
      </P2pSettingsRow>
    </>
  )
}

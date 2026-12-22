import * as React from "react"
import { ShieldAlertIcon } from "lucide-react"

import { Button } from "@vantaloom/ui/components/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@vantaloom/ui/components/dialog"
import { toast } from "@vantaloom/ui/components/sonner"
import { Switch } from "@vantaloom/ui/components/switch"

import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { useLoomnet, useLoomnetValue } from "./api"
import { NS } from "./i18n"

export function InboundAccessModal() {
  const _t = useT(NS)
  const svc = useLoomnet()
  const selectSnap = React.useCallback((s: NonNullable<typeof svc>) => s.snapshot("local"), [])
  const snap = useLoomnetValue(selectSnap, null)

  const current = snap?.pendingInboundPrompts?.[0] ?? null
  const [allowTransit, setAllowTransit] = React.useState(true)
  const [submitting, setSubmitting] = React.useState(false)

  React.useEffect(() => {
    setAllowTransit(true)
  }, [current?.requestId])

  if (!current || !svc) return null

  const handleDecision = async (allow: boolean) => {
    if (submitting) return
    setSubmitting(true)
    try {
      await svc.decideInboundAccess({
        requestId: current.requestId,
        fromNodeId: current.fromNodeId,
        allow,
        allowTransit: allow && allowTransit,
      })
      toast.success(allow ? _t("prompt.allowedToast") : _t("prompt.deniedToast"))
    } catch (err) {
      toast.error(_t("toast.error", { error: err instanceof Error ? err.message : String(err) }))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Dialog open={Boolean(current)}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <div className="flex items-center gap-2">
            <span className="flex size-8 items-center justify-center rounded-lg border border-border bg-muted">
              <ShieldAlertIcon className="size-4 text-foreground" />
            </span>
            <DialogTitle>{_t("prompt.title")}</DialogTitle>
          </div>
          <DialogDescription>{_t("prompt.desc")}</DialogDescription>
        </DialogHeader>

        <div className="divide-y divide-border overflow-hidden rounded-xl border border-border bg-muted/20">
          <div className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-body">
            <span className="text-muted-foreground">{_t("prompt.fromLabel")}</span>
            <span className="font-medium text-foreground">
              {current.fromNodeName || current.fromNodeId}
              {current.fromOs ? ` (${current.fromOs})` : ""}
            </span>
          </div>
          {current.viaNodeName ? (
            <div className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-body">
              <span className="text-muted-foreground">{_t("prompt.viaLabel")}</span>
              <span className="font-medium text-foreground">{current.viaNodeName}</span>
            </div>
          ) : null}
          <div className="flex items-center justify-between gap-3 px-3.5 py-2.5 text-body">
            <span className="shrink-0 text-muted-foreground">{_t("prompt.spkiLabel")}</span>
            <span className="truncate font-mono text-label text-muted-foreground">
              {current.fromSpki
                ? `${current.fromSpki.slice(0, 14)}…${current.fromSpki.slice(-10)}`
                : "—"}
            </span>
          </div>
          <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
            <span className="text-label text-foreground">{_t("prompt.allowTransit")}</span>
            <Switch checked={allowTransit} onCheckedChange={setAllowTransit} disabled={submitting} />
          </div>
        </div>

        <DialogFooter className="gap-2">
          <Button
            type="button"
            variant="outline"
            disabled={submitting}
            onClick={() => void handleDecision(false)}
          >
            {_t("prompt.deny")}
          </Button>
          <Button
            type="button"
            disabled={submitting}
            onClick={() => void handleDecision(true)}
          >
            {_t("prompt.allow")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

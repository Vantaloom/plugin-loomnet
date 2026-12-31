import * as React from "react"
import type { LoomMachineNode, LoomNetSnapshot } from "@vantaloom/contracts"
import { useContributions, useManagedPlugins, useWorkbench } from "@vantaloom/workbench-kernel"
import { Button } from "@vantaloom/ui/components/button"
import { toast } from "@vantaloom/ui/components/sonner"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { type DiagnosticEntry, LOOMNET_DIAGNOSTICS } from "../../../ui/diagnostics"
import { useLoomnet } from "./api"
import { connectionReport } from "./diagnostic-report"
import { NS } from "./i18n"

export function ConnectionDiagnostics({ snapshot, peer, targetNodeId }: {
  snapshot: LoomNetSnapshot
  peer: LoomMachineNode
  targetNodeId: string
}) {
  const ctx = useWorkbench()
  const svc = useLoomnet()
  const _t = useT(NS)
  const providers = useContributions<DiagnosticEntry>(LOOMNET_DIAGNOSTICS)
  const plugins = useManagedPlugins()
  const [result, setResult] = React.useState<{ summary: string[]; text: string }>()
  const [busy, setBusy] = React.useState(false)
  const pending = React.useRef<AbortController | null>(null)
  React.useEffect(() => () => pending.current?.abort(), [])

  const collect = async () => {
    const controller = new AbortController()
    pending.current = controller
    const signal = controller.signal
    setBusy(true)
    const plugin = plugins.find((p) => p.id === "builtin.loomnet")?.kernelState
    const localVersion = targetNodeId === "local" ? plugin?.version : undefined
    const [host, parts] = await Promise.all([
      svc?.hostEnvironment(targetNodeId, signal).catch(() => undefined),
      Promise.all(providers.map(async (provider) => {
        try {
          const part = await provider.collect(ctx, targetNodeId, peer.id, signal)
          return { id: provider.id, ...part }
        } catch {
          return { id: provider.id, summary: _t("diag.unavailable"), report: { unavailable: true } }
        }
      })),
    ])
    if (signal.aborted) return
    const report = connectionReport(snapshot, peer, host?.version, localVersion)
    const summary = parts.map((part) => part.summary)
    if (report.inbound?.error?.side === "other" || report.outbound?.error?.side === "other") {
      summary.unshift(_t("diag.other"))
    }
    if (!parts.length) summary.push(_t("diag.noProvider"))
    const providersData = Object.fromEntries(parts.map((part) => [part.id, part.report]))
    setResult({ summary, text: JSON.stringify({ ...report, providers: providersData }, null, 2) })
    setBusy(false)
  }

  const copy = async () => {
    if (!result) return
    try {
      await navigator.clipboard.writeText(result.text)
      toast.success(_t("diag.copied"))
    } catch {
      toast.error(_t("diag.select"))
    }
  }

  return (
    <div className="flex min-w-0 flex-col gap-2 border-t border-border/60 pt-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium">{_t("diag.title")}</span>
        <div className="flex gap-2">
          <Button size="xs" type="button" variant="outline" disabled={busy} onClick={() => void collect()}>
            {_t(busy ? "diag.loading" : result ? "diag.refresh" : "diag.view")}
          </Button>
          {result && (
            <Button size="xs" type="button" disabled={busy} onClick={() => void copy()}>
              {_t("diag.copy")}
            </Button>
          )}
        </div>
      </div>
      {result && (
        <>
          {result.summary.map((line, i) => <p key={i}>{line}</p>)}
          <p className="text-muted-foreground">{_t("diag.scope")}</p>
          <pre className="max-h-48 select-text overflow-auto rounded-lg bg-muted p-2 font-mono text-caption">{result.text}</pre>
        </>
      )}
    </div>
  )
}

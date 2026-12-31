import { create } from "@bufbuild/protobuf"
import { GetP2pSnapshotRequestSchema, LoomNetP2pService } from "@vantaloom/contracts"
import { t } from "@vantaloom/plugin-sdk/shared/i18n"
import type { DiagnosticEntry } from "../../../ui/diagnostics"
import { NS } from "./i18n"
import { lastPunch, punchReport } from "./diagnostic-report"

export const PUNCH_DIAGNOSTICS: DiagnosticEntry = {
  id: "p2p",
  async collect(ctx, nodeId, peerId, signal) {
    const response = await ctx.backend.transport.client(LoomNetP2pService).getP2pSnapshot(
      create(GetP2pSnapshotRequestSchema, { target: { nodeId }, diagnosticsPeerId: peerId }),
      { signal, timeoutMs: 4000, headers: nodeId === "local" ? undefined : { "X-Vantaloom-Node-Id": nodeId } }
    )
    const report = punchReport(response, peerId)
    const { kind, totals, latest } = lastPunch(report)
    const summary = [t(NS, `diag.${kind}`)]
    if (latest && totals) {
      summary.push(t(NS, latest.inbound ? "diag.inbound" : "diag.outbound"))
      if ("probe" in latest.stageMs) {
        summary.push(t(NS, "diag.counts", { ...totals, rejected: latest.rejected }))
        const window = latest.probeWindow
        if (window) {
          summary.push(t(NS, "diag.socket", {
            packets: window.socketPackets, punch: window.punchPackets,
            unmatched: window.unmatchedPackets, malformed: window.malformedPackets,
          }))
          if (window.mappedSent || window.predictedSent) {
            summary.push(t(NS, "diag.targets", { mapped: window.mappedSent, predicted: window.predictedSent }))
          }
          if (window.mappingChanged) summary.push(t(NS, "diag.remapped"))
          if (window.mappingCheck === "no-reply") summary.push(t(NS, "diag.stunMiss"))
          if (window.routeComparison === "different-source") summary.push(t(NS, "diag.splitRoute"))
          if (window.mappedDialError) summary.push(t(NS, "diag.mappedFailed"))
          else if (window.mappedDial && latest.outcome === "success") summary.push(t(NS, "diag.mappedConnected"))
        }
      }
      if (latest.connectedPath === "shared") summary.push(t(NS, "diag.shared"))
    }
    if (report.retryAtMs) {
      summary.push(t(NS, "diag.retry", { time: new Date(report.retryAtMs).toLocaleTimeString() }))
    }
    return { summary: summary.join(" · "), report }
  },
}

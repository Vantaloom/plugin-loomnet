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
      }
      if (latest.connectedPath === "shared") summary.push(t(NS, "diag.shared"))
    }
    if (report.retryAtMs) {
      summary.push(t(NS, "diag.retry", { time: new Date(report.retryAtMs).toLocaleTimeString() }))
    }
    return { summary: summary.join(" · "), report }
  },
}

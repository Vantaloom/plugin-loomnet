import type { Context } from "@vantaloom/workbench-kernel"
import { REASONS } from "./i18n"

export const LOOMNET_DIAGNOSTICS = "loomnet.diagnostics"

/** Providers project their own measurements onto a bounded, shareable schema.
 * Localized summaries stay in the UI. Never pass snapshots, errors or arbitrary strings. */
export interface DiagnosticEntry {
  id: string
  collect: (ctx: Context, nodeId: string, peerId: string, signal: AbortSignal) => Promise<{
    summary: string
    report: Record<string, unknown>
  }>
}

export function category(value: string | undefined, allowed: readonly string[]) {
  return value && allowed.includes(value) ? value : "unknown"
}

export function reasonCode(code: string) {
  return Object.hasOwn(REASONS.zh, code) && !code.includes(".") ? code : "unknown"
}

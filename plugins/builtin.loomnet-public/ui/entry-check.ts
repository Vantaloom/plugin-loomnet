import { useWorkbench } from "@vantaloom/workbench-kernel"
import { type TFunction, useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { openTutorial, reasonText } from "../../../ui/reason"
import type { LoomnetCheck, LoomnetCheckEntry } from "../../../ui/transport-panels"
import { entryState } from "./entry-state"
import { NS } from "./i18n"
import { type PublicEntry, usePublicEntry } from "./use-public-entry"

/** 开关入口的那一个按钮。检测结果和公网直连页用同一个。 */
export function entryAction(t: TFunction, entry: PublicEntry): LoomnetCheck["action"] {
  if (!entry.status) return undefined
  const state = entryState(entry.status)
  if (entry.busy) return { label: t("busy"), busy: true, run: () => {} }
  switch (state.kind) {
    case "closed":
      return { label: t("open"), run: () => void entry.open() }
    case "port":
      return state.suggest
        ? { label: t("usePort", { port: String(state.suggest) }), run: () => void entry.open(state.suggest) }
        : { label: t("open"), run: () => void entry.open() }
    case "failed":
      return { label: t("open"), run: () => void entry.open() }
    case "hub":
      return undefined
    default:
      return { label: t("close"), quiet: true, run: () => void entry.close() }
  }
}

const useEntryCheck: LoomnetCheckEntry["useCheck"] = ({ targetNodeId, onFleetChanged, hubEndpoint }) => {
  const ctx = useWorkbench()
  const t = useT(NS)
  const local = ctx.backend.normalizeNodeId(targetNodeId) === "local"
  const entry = usePublicEntry(local, onFleetChanged)
  if (!local) return null
  if (!entry.status) return { tone: "muted", tag: entry.error ? t("tag.unknown") : t("tag.checking"), detail: entry.error }

  const state = entryState(entry.status)
  const action = entryAction(t, entry)
  const recheck = entry.refresh
  switch (state.kind) {
    case "open":
      return { tone: "ok", tag: t("tag.yes"), detail: `${entry.status.endpoint} · ${entry.status.latency} ms`, conclusion: t("conclusion.open"), action, recheck }
    case "checking":
      return { tone: "muted", tag: t("tag.checking"), conclusion: t("conclusion.checking"), action, recheck }
    case "closed":
      return { tone: "warn", tag: t("tag.closed"), conclusion: t("conclusion.closed"), action, recheck }
    case "port":
      return { tone: "warn", tag: t("tag.no"), detail: state.why.detail, conclusion: reasonText(state.why), action, recheck }
    case "unreachable":
      return {
        tone: "warn",
        tag: t("tag.no"),
        detail: state.why.detail,
        conclusion: t("conclusion.unreachable"),
        action: { label: t("elsewhere"), run: () => openTutorial(hubEndpoint, state.why.code) },
        recheck,
      }
    case "failed":
      return { tone: "warn", tag: t("tag.no"), detail: state.why.detail, conclusion: reasonText(state.why), action, recheck }
    case "hub":
      return { tone: "muted", tag: t("tag.unknown"), recheck }
  }
}

export const ENTRY_CHECK: Pick<LoomnetCheckEntry, "id" | "order" | "useCheck"> = { id: "public", order: 40, useCheck: useEntryCheck }

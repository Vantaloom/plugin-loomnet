import { ZapIcon } from "lucide-react"
import type { Context } from "@vantaloom/workbench-kernel"

import {
  LOOMNET_CHECKS,
  LOOMNET_SETTINGS_PAGE,
  LOOMNET_TRANSPORT_PANELS,
  type LoomnetCheckEntry,
  type LoomnetTransportPanelEntry,
} from "../../../ui/transport-panels"
import {
  SETTINGS_DIALOG_IDS,
  settingsPagesList,
  type SettingsPageEntry,
} from "@vantaloom/plugin-sdk/plugins/settings/extension-points"
import { registerMessages, t } from "@vantaloom/plugin-sdk/shared/i18n"

import { MESSAGES, NS } from "./i18n"
import { LoomNetP2pPanel, LoomNetP2pStandalonePage } from "./panel"
import { PUNCH_CHECK } from "./punch-check"
import { LOOMNET_DIAGNOSTICS, type DiagnosticEntry } from "../../../ui/diagnostics"
import { PUNCH_DIAGNOSTICS } from "./punch-diagnostics"

export const inject = ["ui", "backend"]

export function apply(ctx: Context): void {
  ctx.effect(() => registerMessages(NS, MESSAGES))
  ctx.ui.contribute<DiagnosticEntry>(LOOMNET_DIAGNOSTICS, PUNCH_DIAGNOSTICS)
  ctx.ui.contribute<LoomnetCheckEntry>(LOOMNET_CHECKS, { ...PUNCH_CHECK, label: () => t(NS, "check.label") })
  ctx.ui.contribute<LoomnetTransportPanelEntry>(LOOMNET_TRANSPORT_PANELS, {
    id: "p2p",
    order: 20,
    label: () => t(NS, "tab.label"),
    icon: ZapIcon,
    render: (props) => <LoomNetP2pPanel {...props} />,
  })
  ctx.ui.contribute<SettingsPageEntry>(settingsPagesList(SETTINGS_DIALOG_IDS.extensions), {
    id: "loomnet-p2p",
    parent: LOOMNET_SETTINGS_PAGE,
    group: "extensions",
    order: 27,
    scope: "machine",
    label: () => t(NS, "tab.label"),
    icon: ZapIcon,
    description: () => t(NS, "settings.description"),
    mode: "scroll",
    render: () => <LoomNetP2pStandalonePage />,
  })
}

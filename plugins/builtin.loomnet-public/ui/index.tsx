import { GlobeIcon } from "lucide-react"
import type { Context } from "@vantaloom/workbench-kernel"

import {
  LOOMNET_SETTINGS_PAGE,
  LOOMNET_TRANSPORT_PANELS,
  type LoomnetTransportPanelEntry,
} from "../../../ui/transport-panels"
import {
  SETTINGS_DIALOG_IDS,
  settingsPagesList,
  type SettingsPageEntry,
} from "@vantaloom/plugin-sdk/plugins/settings/extension-points"
import { registerMessages, t } from "@vantaloom/plugin-sdk/shared/i18n"

import { MESSAGES, NS } from "./i18n"
import { LoomNetPublicPanel, LoomNetPublicStandalonePage } from "./panel"

export const inject = ["ui", "backend"]

export function apply(ctx: Context): void {
  ctx.effect(() => registerMessages(NS, MESSAGES, "builtin.loomnet-public"))
  ctx.ui.contribute<LoomnetTransportPanelEntry>(LOOMNET_TRANSPORT_PANELS, {
    id: "public",
    order: 30,
    label: () => t(NS, "tab.label"),
    icon: GlobeIcon,
    render: (props) => <LoomNetPublicPanel {...props} />,
  })
  ctx.ui.contribute<SettingsPageEntry>(settingsPagesList(SETTINGS_DIALOG_IDS.extensions), {
    id: "loomnet-public",
    parent: LOOMNET_SETTINGS_PAGE,
    group: "extensions",
    order: 28,
    scope: "user",
    label: () => t(NS, "tab.label"),
    icon: GlobeIcon,
    description: () => t(NS, "settings.description"),
    mode: "scroll",
    render: () => <LoomNetPublicStandalonePage />,
  })
}

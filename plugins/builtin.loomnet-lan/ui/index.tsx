import { NetworkIcon } from "lucide-react"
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
import { LoomNetLanPanel, LoomNetLanStandalonePage } from "./panel"

export const inject = ["ui", "backend"]

export function apply(ctx: Context): void {
  ctx.effect(() => registerMessages(NS, MESSAGES, "builtin.loomnet-lan"))
  ctx.ui.contribute<LoomnetTransportPanelEntry>(LOOMNET_TRANSPORT_PANELS, {
    id: "lan",
    order: 10,
    label: () => t(NS, "tab.label"),
    icon: NetworkIcon,
    render: (props) => <LoomNetLanPanel {...props} />,
  })
  ctx.ui.contribute<SettingsPageEntry>(settingsPagesList(SETTINGS_DIALOG_IDS.extensions), {
    id: "loomnet-lan",
    parent: LOOMNET_SETTINGS_PAGE,
    group: "extensions",
    order: 26,
    scope: "user",
    label: () => t(NS, "tab.label"),
    icon: NetworkIcon,
    description: () => t(NS, "settings.description"),
    mode: "scroll",
    render: () => <LoomNetLanStandalonePage />,
  })
}

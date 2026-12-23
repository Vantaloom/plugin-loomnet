import { MonitorSmartphoneIcon } from "lucide-react"
import type { Context } from "@vantaloom/workbench-kernel"

import {
  SETTINGS_DIALOG_IDS,
  SETTINGS_PAGE_GROUPS,
  settingsPagesList,
  type SettingsPageEntry,
} from "@vantaloom/plugin-sdk/plugins/settings/extension-points"
import { MACHINE_SOURCES, type MachineSourceEntry, SHELL_SLOTS } from "@vantaloom/plugin-sdk/plugins/shell/extension-points"
import { registerMessages, t } from "@vantaloom/plugin-sdk/shared/i18n"

import { LOOMNET_SETTINGS_PAGE } from "../../../ui/transport-panels"
import { LOOMNET_SERVICE, SELF_ONLY } from "./api"
import { DeviceConnectionsButton } from "./fleet-button"
import { MESSAGES, NS } from "./i18n"
import { InboundAccessModal } from "./inbound-access-modal"
import { LoomnetFleetService } from "./service/loomnet-fleet-service"
import { LoomNetSettingsPage } from "./settings-page"

/** 机器列表还没取到时给空的，底座就不会以为别的机器都没了。 */
const NOT_LOADED: readonly [] = []

export const inject = ["ui", "backend", "shell"]
export const provides = [LOOMNET_SERVICE]

export function apply(ctx: Context): void {
  ctx.effect(() => registerMessages(NS, MESSAGES, "builtin.loomnet"))
  const fleet = new LoomnetFleetService(ctx)
  ctx.ui.contribute<MachineSourceEntry>(MACHINE_SOURCES, {
    id: "loomnet",
    machines: () => (fleet.machines() === SELF_ONLY ? NOT_LOADED : fleet.machines()),
    subscribe: (listener) => fleet.subscribe(listener),
    settingsPage: LOOMNET_SETTINGS_PAGE,
  })
  ctx.ui.contributeSlot(SHELL_SLOTS.titlebarLeftActions, {
    id: "fleet-connections",
    order: 20,
    render: () => <DeviceConnectionsButton />,
  })
  ctx.ui.contributeSlot(SHELL_SLOTS.stageOverlay, {
    id: "loomnet-inbound-access-modal",
    order: 45,
    render: () => <InboundAccessModal />,
  })

  const pageSpec: SettingsPageEntry = {
    id: LOOMNET_SETTINGS_PAGE,
    group: "extensions",
    order: 25,
    scope: "user",
    label: () => t(NS, "plugin.name"),
    icon: MonitorSmartphoneIcon,
    description: () => t(NS, "settings.description"),
    mode: "scroll",
    render: () => <LoomNetSettingsPage />,
  }
  ctx.ui.contribute<SettingsPageEntry>(
    settingsPagesList(SETTINGS_DIALOG_IDS.extensions),
    pageSpec
  )
  ctx.ui.contribute<SettingsPageEntry>(settingsPagesList(SETTINGS_DIALOG_IDS.settings), {
    ...pageSpec,
    group: SETTINGS_PAGE_GROUPS.resources,
    requiresPin: true,
  })
}

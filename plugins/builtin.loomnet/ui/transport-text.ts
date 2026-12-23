import type { TFunction } from "@vantaloom/plugin-sdk/shared/i18n"

import type { LoomTransport } from "./api"

/** 现在是怎么连上的。经别的电脑转发时带上那台的名字。 */
export function transportText(t: TFunction, kind: LoomTransport, path: readonly string[] = []): string {
  if (kind === "mesh" && path.length >= 3) return t("fleet.routeVia", { name: path[1]! })
  return t(`transport.${kind}`)
}

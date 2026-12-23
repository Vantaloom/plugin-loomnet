// 各种连接方式和「多机互联」设置页之间的约定：一种方式在那一页上占一栏，另有自己的子页。

import type * as React from "react"
import type { LabelText } from "@vantaloom/workbench-kernel"

/** 「多机互联」在「定制与扩展」弹窗里的页 id。 */
export const LOOMNET_SETTINGS_PAGE = "loomnet"

export const LOOMNET_TRANSPORT_PANELS = "loomnet.transport-panels"

export interface LoomnetTransportPanelProps {
  targetNodeId: string
  onFleetChanged: () => void
}

export interface LoomnetTransportPanelEntry {
  id: string
  order?: number
  label: LabelText
  icon?: React.ComponentType<{ className?: string }>
  render: (props: LoomnetTransportPanelProps) => React.ReactNode
}

export function SettingsCard({
  title,
  meta,
  action,
  children,
}: {
  title: string
  meta?: React.ReactNode
  action?: React.ReactNode
  children: React.ReactNode
}) {
  return (
    <section className="overflow-hidden rounded-xl border border-border">
      <div className="flex h-11 items-center justify-between gap-3 border-b border-border px-4">
        <div className="flex min-w-0 items-baseline gap-2.5">
          <h3 className="text-body font-semibold text-foreground">{title}</h3>
          {meta}
        </div>
        {action ? <div className="flex shrink-0 items-center gap-1.5">{action}</div> : null}
      </div>
      <div className="flex flex-col">{children}</div>
    </section>
  )
}

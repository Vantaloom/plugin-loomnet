// 各种连接方式和「多机互联」设置页之间的约定：一种方式在那一页上占一栏，另有自己的子页。

import type * as React from "react"
import type { LabelText } from "@vantaloom/workbench-kernel"

import { cn } from "@vantaloom/ui/lib/utils"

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

/** 检测结果里的一行。每种连接方式说自己这一项行不行，需要用户做什么时再给出结论和按钮。 */
export const LOOMNET_CHECKS = "loomnet.checks"

export type CheckTone = "ok" | "warn" | "bad" | "muted"

export interface LoomnetCheck {
  tone: CheckTone
  /** 右边那个标签：可以、不行、检测中…… */
  tag: string
  /** 技术细节，收在「详情」里。 */
  detail?: string
  conclusion?: string
  action?: { label: string; busy?: boolean; quiet?: boolean; run: () => void }
  recheck?: () => Promise<void>
}

export interface LoomnetCheckEntry {
  id: string
  order?: number
  label: LabelText
  /** 是 React 钩子。这一项在这台电脑上说不了时给 null，整行不显示。 */
  useCheck: (props: LoomnetTransportPanelProps & { hubEndpoint: string }) => LoomnetCheck | null
}

const TONE_CLASS: Record<CheckTone, string> = {
  ok: "bg-success/10 text-success-ink",
  warn: "bg-warning/10 text-warning-ink",
  bad: "bg-destructive/10 text-destructive",
  muted: "bg-foreground/[0.06] text-muted-foreground",
}

export function StatusTag({ tone, children }: { tone: CheckTone; children: React.ReactNode }) {
  return (
    <span className={cn("inline-flex h-5 shrink-0 items-center rounded-full px-2 text-caption", TONE_CLASS[tone])}>
      {children}
    </span>
  )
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

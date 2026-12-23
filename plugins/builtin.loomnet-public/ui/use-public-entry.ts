import * as React from "react"
import { create } from "@bufbuild/protobuf"
import {
  LoomNetPublicService,
  PublicConfigSchema,
  PublicControlRequestSchema,
  type PublicConfig,
  type PublicControlResponse,
} from "@vantaloom/contracts"
import { useWorkbench } from "@vantaloom/workbench-kernel"

const REFRESH_MS = 3000

export interface PublicEntry {
  status: PublicControlResponse | undefined
  /** 请求本身失败时的报错。入口的问题在 status.issue 里。 */
  error: string
  busy: boolean
  refresh: () => Promise<void>
  open: (port?: number) => Promise<void>
  close: () => Promise<void>
  save: (config: PublicConfig) => Promise<boolean>
  disconnect: (streamId: string) => Promise<void>
}

/** 本机公网入口的状态和操作。enabled 为 false（在看别的电脑）时什么都不请求。 */
export function usePublicEntry(enabled: boolean, onChanged: () => void): PublicEntry {
  const ctx = useWorkbench()
  const [status, setStatus] = React.useState<PublicControlResponse>()
  const [error, setError] = React.useState("")
  const [busy, setBusy] = React.useState(false)
  const latest = React.useRef(0)
  const changed = React.useRef(onChanged)
  changed.current = onChanged

  const call = React.useCallback(
    async (action: string, config?: PublicConfig, streamId?: string) => {
      const turn = ++latest.current // 后发的请求先回来时，先发的作废
      try {
        const next = await ctx.backend.transport
          .client(LoomNetPublicService)
          .publicControl(create(PublicControlRequestSchema, { action, config, streamId }))
        if (turn !== latest.current) return true
        setStatus(next)
        setError("")
        return true
      } catch (err) {
        if (turn === latest.current) setError(err instanceof Error ? err.message : String(err))
        return false
      }
    },
    [ctx]
  )
  const run = React.useCallback(
    async (action: string, config?: PublicConfig, streamId?: string) => {
      setBusy(true)
      try {
        return await call(action, config, streamId)
      } finally {
        setBusy(false)
        changed.current()
      }
    },
    [call]
  )

  React.useEffect(() => {
    if (!enabled || busy) return
    void call("status")
    const timer = window.setInterval(() => void call("status"), REFRESH_MS)
    return () => window.clearInterval(timer)
  }, [busy, call, enabled])

  return React.useMemo(
    () => ({
      status,
      error,
      busy,
      refresh: async () => void (await call("status")),
      open: async (port) => void (await run("open", port ? create(PublicConfigSchema, { port }) : undefined)),
      close: async () => void (await run("close")),
      save: (config) => run("save", config),
      disconnect: async (streamId) => void (await run("disconnect", undefined, streamId)),
    }),
    [busy, call, error, run, status]
  )
}

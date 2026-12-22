import * as React from "react"
import { PlusIcon, RotateCcwIcon, XIcon } from "lucide-react"
import type { StunWitnessSample } from "@vantaloom/contracts"

import { Button } from "@vantaloom/ui/components/button"
import { Input } from "@vantaloom/ui/components/input"
import { cn } from "@vantaloom/ui/lib/utils"

import { Hint } from "@vantaloom/plugin-sdk/shared/hint"
import { useT } from "@vantaloom/plugin-sdk/shared/i18n"

import { NS } from "./i18n"

export function P2pStunEditor({
  stunServers,
  defaultStunServers,
  witnesses,
  saving,
  onSaveStunServers,
}: {
  stunServers: readonly string[]
  defaultStunServers: readonly string[]
  witnesses: readonly StunWitnessSample[]
  saving: boolean
  onSaveStunServers: (next: string[]) => Promise<void> | void
}) {
  const _t = useT(NS)
  const [draft, setDraft] = React.useState("")

  const witnessByServer = React.useMemo(() => {
    const map = new Map<string, StunWitnessSample>()
    for (const w of witnesses) {
      if (w.stunServer) map.set(w.stunServer, w)
    }
    return map
  }, [witnesses])

  const defaultSet = React.useMemo(() => new Set(defaultStunServers), [defaultStunServers])
  const isModified = React.useMemo(() => {
    if (defaultStunServers.length === 0) return false
    if (stunServers.length !== defaultStunServers.length) return true
    return stunServers.some((s, idx) => s !== defaultStunServers[idx])
  }, [defaultStunServers, stunServers])

  const handleAdd = () => {
    const trimmed = draft.trim()
    if (!trimmed || saving) return
    if (stunServers.includes(trimmed)) {
      setDraft("")
      return
    }
    void Promise.resolve(onSaveStunServers([...stunServers, trimmed]))
      .then(() => {
        setDraft("")
      })
      .catch(() => {})
  }

  const handleRemove = (target: string) => {
    if (saving || stunServers.length <= 1) return
    void onSaveStunServers(stunServers.filter((s) => s !== target))
  }

  const handleReset = () => {
    if (saving || defaultStunServers.length === 0) return
    void onSaveStunServers([...defaultStunServers])
  }

  return (
    <div className="flex flex-col gap-2.5 border-b border-border bg-background/40 px-4 py-3 last:border-b-0">
      <div className="flex items-center gap-2">
        <Input
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault()
              handleAdd()
            }
          }}
          placeholder={_t("stun.inputPlaceholder")}
          aria-label={_t("stun.inputPlaceholder")}
          disabled={saving}
          className="h-8 min-w-0 flex-1 font-mono text-label"
        />
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={!draft.trim() || saving}
          onClick={handleAdd}
        >
          <PlusIcon />
          {_t("stun.addBtn")}
        </Button>
        {isModified ? (
          <Button
            type="button"
            size="sm"
            variant="ghost"
            disabled={saving}
            onClick={handleReset}
          >
            <RotateCcwIcon />
            {_t("stun.resetBtn")}
          </Button>
        ) : null}
      </div>

      <div className="flex flex-wrap gap-1.5">
        {stunServers.map((srv) => {
          const w = witnessByServer.get(srv)
          const reachable = Boolean(w?.reachable)
          const isBuiltin = defaultSet.has(srv)
          const sourceTag = isBuiltin ? _t("stun.tagBuiltin") : _t("stun.tagCustom")
          const statusDetail = w
            ? reachable
              ? _t("stun.witnessOk", {
                  rtt: String(w.rttMs),
                  mapped: w.mappedAddr || "—",
                  source: sourceTag,
                })
              : _t("stun.witnessFail", {
                  error: w.errorMessage || _t("stun.unreachable"),
                  source: sourceTag,
                })
            : _t("stun.witnessPending", { source: sourceTag })

          return (
            <div
              key={srv}
              className="inline-flex h-7 max-w-full items-center gap-1.5 rounded-md border border-border bg-background px-2 text-label"
            >
              <Hint label={statusDetail} side="top">
                <span className="inline-flex min-w-0 items-center gap-1.5">
                  <span
                    aria-hidden
                    className={cn(
                      "size-1.5 shrink-0 rounded-full",
                      reachable ? "bg-success" : "bg-muted-foreground/40"
                    )}
                  />
                  <span className="truncate font-mono text-foreground">{srv}</span>
                  {reachable && w ? (
                    <span className="shrink-0 font-mono text-caption text-muted-foreground tabular-nums">
                      {w.rttMs}ms
                    </span>
                  ) : null}
                </span>
              </Hint>
              <Hint label={_t("stun.removeHint", { server: srv })} side="top">
                <button
                  type="button"
                  aria-label={_t("stun.removeHint", { server: srv })}
                  disabled={saving || stunServers.length <= 1}
                  onClick={() => handleRemove(srv)}
                  className="grid size-4 shrink-0 place-items-center rounded text-muted-foreground transition-colors hover:bg-destructive/10 hover:text-destructive disabled:opacity-35"
                >
                  <XIcon className="size-3" />
                </button>
              </Hint>
            </div>
          )
        })}
      </div>
    </div>
  )
}

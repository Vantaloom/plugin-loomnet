import type { LoomTrafficStats } from "@vantaloom/contracts"

export function toSafeNumber(v: bigint | number | undefined | null): number {
  if (v === undefined || v === null) return 0
  return typeof v === "bigint" ? Number(v) : v
}

export function formatTrafficBytes(raw: bigint | number | undefined | null): string {
  const n = Math.max(0, toSafeNumber(raw))
  if (n < 1024) return `${Math.round(n)} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n >= 100 * 1024 ? 0 : 1)} KB`
  if (n < 1024 * 1024 * 1024) {
    const mb = n / (1024 * 1024)
    return `${mb.toFixed(mb >= 100 ? 0 : 1)} MB`
  }
  const gb = n / (1024 * 1024 * 1024)
  return `${gb.toFixed(2)} GB`
}

export function formatTrafficRate(bytesPerSec: bigint | number | undefined | null): string {
  const n = Math.max(0, toSafeNumber(bytesPerSec))
  if (n <= 0) return "0 B/s"
  return `${formatTrafficBytes(n)}/s`
}

export function hasTrafficActivity(tf?: LoomTrafficStats | null): boolean {
  if (!tf) return false
  return (
    toSafeNumber(tf.txBytes) > 0 ||
    toSafeNumber(tf.rxBytes) > 0 ||
    tf.activeStreams > 0 ||
    toSafeNumber(tf.errorCount) > 0
  )
}

export function hasLiveTrafficRate(tf?: LoomTrafficStats | null): boolean {
  if (!tf) return false
  return toSafeNumber(tf.txBytesPerSec) > 0 || toSafeNumber(tf.rxBytesPerSec) > 0
}

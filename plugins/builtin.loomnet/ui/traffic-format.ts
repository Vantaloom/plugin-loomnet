import type { LoomTrafficStats } from "@vantaloom/contracts"

import { formatBytes, toSafeNumber } from "../../../ui/bytes"

export { formatBytes as formatTrafficBytes, toSafeNumber }

export function formatTrafficRate(bytesPerSec: bigint | number | undefined | null): string {
  const n = Math.max(0, toSafeNumber(bytesPerSec))
  if (n <= 0) return "0 B/s"
  return `${formatBytes(n)}/s`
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

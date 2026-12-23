export function toSafeNumber(v: bigint | number | undefined | null): number {
  if (v === undefined || v === null) return 0
  return typeof v === "bigint" ? Number(v) : v
}

export function formatBytes(raw: bigint | number | undefined | null): string {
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

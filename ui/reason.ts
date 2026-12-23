import { getLocale } from "@vantaloom/plugin-sdk/shared/i18n"

import { REASONS } from "./i18n"

/** 后端给出的原因，格式是 `[编号?参数] 说明：技术细节`，见 README 的「Reason codes」。 */
export interface Reason {
  code: string
  params: Readonly<Record<string, string>>
  detail: string
  /** 编号后面的整句，编号比界面新时照原样显示。 */
  raw: string
}

const WIRE = /^\[([a-z][a-z0-9-]*)(?:\?([^\]]*))?\] ?([\s\S]*)$/

export function parseReason(text: string | undefined): Reason | null {
  const hit = WIRE.exec(text ?? "")
  if (!hit) return null
  const raw = hit[3] ?? ""
  const colon = raw.indexOf("：")
  return {
    code: hit[1]!,
    params: Object.fromEntries(new URLSearchParams(hit[2] ?? "")),
    detail: colon < 0 ? "" : raw.slice(colon + 1),
    raw,
  }
}

export function reasonText(why: Reason, locale: string = getLocale()): string {
  const words: Readonly<Record<string, string>> = locale === "en" ? REASONS.en : REASONS.zh
  const variant = why.code === "direct-failed" ? why.params.stage : why.params.owner ? "owner" : why.params.side
  const text = (variant && words[`${why.code}.${variant}`]) || words[why.code] || why.raw
  return text.replace(/\{(\w+)\}/g, (_, key: string) => why.params[key] ?? "")
}

/** 没有编号的报错照原样显示。 */
export const uncoded = (text: string): Reason => ({ code: "", params: {}, detail: "", raw: text })

export function problemText(text: string, locale?: string): string {
  return reasonText(parseReason(text) ?? uncoded(text), locale)
}

/** Hub 教程里和编号同名的那一节。 */
export function openTutorial(hubEndpoint: string, code: string): void {
  if (!/^https?:\/\//i.test(hubEndpoint)) return
  const part = /^[a-z][a-z0-9-]*$/.test(code) ? "/" + code : ""
  window.open(`${hubEndpoint.replace(/\/+$/, "")}/#docs/connect-fix${part}`, "_blank", "noopener,noreferrer")
}

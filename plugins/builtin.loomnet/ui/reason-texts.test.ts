import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { REASONS } from "../../../ui/i18n"
import { problemText } from "../../../ui/reason"

test("README 里每个编号都有中英文说明", () => {
  const readme = readFileSync(new URL("../../../README.md", import.meta.url), "utf8")
  const codes = [...readme.matchAll(/^\| `([a-z-]+)` \|/gm)].map((m) => m[1]!)
  assert.ok(codes.length >= 20)
  for (const words of [REASONS.zh, REASONS.en]) {
    const told = Object.keys(words).filter((key) => !key.includes("."))
    assert.deepEqual(told.sort(), [...codes].sort())
  }
  const other = [...readme.matchAll(/^\| `([a-z-]+)\?side=other` \| (.+) \|$/gm)]
  assert.ok(other.length >= 6)
  for (const [, code, text] of other) {
    assert.equal(problemText(`[${code}?side=other] `, "zh"), text)
    assert.notEqual(problemText(`[${code}?side=other] `, "en"), problemText(`[${code}] `, "en"))
  }
})

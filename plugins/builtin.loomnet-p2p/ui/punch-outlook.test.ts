import assert from "node:assert/strict"
import { test } from "node:test"
import { NatBehaviorClass } from "@vantaloom/contracts"

import { punchOutlook } from "./punch-outlook"

test("打洞这一行分得清可以、不一定、不行和还没测", () => {
  const at = (behavior: NatBehaviorClass, enabled = true) => punchOutlook(enabled, behavior).kind
  assert.equal(at(NatBehaviorClass.ENDPOINT_INDEPENDENT_CONE), "yes")
  assert.equal(at(NatBehaviorClass.HARD_SYMMETRIC), "unsure")
  assert.equal(at(NatBehaviorClass.UDP_BLOCKED), "blocked")
  assert.equal(at(NatBehaviorClass.UNSPECIFIED), "checking")
  assert.equal(at(NatBehaviorClass.UDP_BLOCKED, false), "off")
})

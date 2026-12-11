// Run with `npm test` (Node's own test runner; no extra dependency).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { checkDeviceId, formatDeviceId } from "../src/deviceId.ts";

interface Case {
  input: string;
  valid: boolean;
  digits?: string;
  display?: string;
  why?: string;
}

const vectors = JSON.parse(
  readFileSync(
    new URL("../../../crates/protocol/tests/vectors/device_id.json", import.meta.url),
    "utf8",
  ),
) as { cases: Case[] };

test("shared vectors", () => {
  assert.ok(vectors.cases.length >= 10);
  for (const c of vectors.cases) {
    if (c.valid) {
      assert.equal(checkDeviceId(c.input), "ok", c.input);
      assert.equal(formatDeviceId(c.input), c.display, c.input);
    } else {
      assert.notEqual(checkDeviceId(c.input), "ok", `${c.input} (${c.why})`);
    }
  }
});

test("typing in progress", () => {
  assert.equal(checkDeviceId(""), "empty");
  assert.equal(checkDeviceId("123 45"), "incomplete");
  assert.equal(checkDeviceId("123a"), "invalid");
  assert.equal(formatDeviceId("1234567"), "123 4567");
  assert.equal(formatDeviceId("123-4567-89"), "123 4567 89");
});

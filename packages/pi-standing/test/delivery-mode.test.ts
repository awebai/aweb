import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// The extension resolves its welcome store under HOME at module load, so a
// fake HOME must be in place before the module under test is imported.
const testHome = mkdtempSync(join(tmpdir(), "aweb-pi-delivery-home-"));
process.env.HOME = testHome;

const {
  PI_EXTERNAL_DELIVERY_NOTICE,
  PI_EXTERNAL_DELIVERY_STATUS,
  resolvePiDelivery,
} = await import("../src/index.ts");

test("an unset AWEB_DELIVERY leaves delivery with the Pi channel loop", () => {
  assert.deepEqual(resolvePiDelivery({}), { mode: "channel" });
  assert.deepEqual(resolvePiDelivery({ AWEB_DELIVERY: "channel" }), { mode: "channel" });
});

test("AWEB_DELIVERY=session reports external delivery in one line and one status", () => {
  const decision = resolvePiDelivery({ AWEB_DELIVERY: "session" });
  assert.equal(decision.mode, "session");
  assert.equal(decision.notice, PI_EXTERNAL_DELIVERY_NOTICE);
  assert.equal(decision.notice?.split("\n").length, 1);
  assert.equal(decision.status, PI_EXTERNAL_DELIVERY_STATUS);
});

test("an unknown AWEB_DELIVERY warns and keeps the Pi channel loop", () => {
  const decision = resolvePiDelivery({ AWEB_DELIVERY: "external" });
  assert.equal(decision.mode, "channel");
  assert.match(String(decision.warning), /AWEB_DELIVERY/);
  assert.equal(decision.notice, undefined);
});

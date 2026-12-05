// aweb.messaging's retire: it reconciles only within the seat receipt it was handed. With no step
// started and no seat home, there is nothing to delete; any started step, or a seat home the
// receipt does not account for, is an incomplete cleanup that keeps the home (seat-binding r4
// §5-6). It never revokes anything.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { initialReceipt, withStep } from "../oats-package/capabilities/aweb-messaging/lib/receipt.mjs";
import { retireSeat } from "../oats-package/capabilities/aweb-messaging/lib/seat-retire.mjs";

function home(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "aweb-retire-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const h = join(root, "dev-1");
  mkdirSync(h);
  return h;
}
const receiptFor = (h) => initialReceipt({ binding_id: "0b6f0f5e-6a0e-4c4b-9a52-2c3a4f1b7d10", instance_home: h, seat_home: join(h, ".aweb-standing-seat") });

test("no receipt and no seat home: nothing to delete", (t) => {
  const h = home(t);
  assert.deepEqual(retireSeat({ OATS_INSTANCE_HOME: h, OATS_META: "{}" }), { meta: { retired: false, reason: "nothing-to-delete" } });
  assert.deepEqual(retireSeat({ OATS_INSTANCE_HOME: h }), { meta: { retired: false, reason: "nothing-to-delete" } });
});

test("a receipt with every step unstarted: nothing to delete", (t) => {
  const h = home(t);
  assert.deepEqual(retireSeat({ OATS_INSTANCE_HOME: h, OATS_META: JSON.stringify(receiptFor(h)) }), { meta: { retired: false, reason: "nothing-to-delete" } });
});

test("a started step is an incomplete cleanup naming it", (t) => {
  const h = home(t);
  const r = withStep(receiptFor(h), "create", { state: "intended", attempt_key: "k", intent: { path: "/x", sha256: "0".repeat(64) } });
  const answer = retireSeat({ OATS_INSTANCE_HOME: h, OATS_META: JSON.stringify(r) });
  assert.equal(answer.meta.retired, false);
  assert.equal(answer.meta.reason, "seat_steps_unreconciled");
  assert.match(answer.warning, /create \(intended\)/);
});

test("a seat home with no started step is an incomplete cleanup", (t) => {
  const h = home(t);
  mkdirSync(join(h, ".aweb-standing-seat"));
  const answer = retireSeat({ OATS_INSTANCE_HOME: h, OATS_META: JSON.stringify(receiptFor(h)) });
  assert.equal(answer.meta.reason, "seat_home_unaccounted");
});

test("a home that moved since its binding refuses to reconcile", (t) => {
  const h = home(t);
  const answer = retireSeat({ OATS_INSTANCE_HOME: h, OATS_META: JSON.stringify(receiptFor("/elsewhere/dev-1")) });
  assert.equal(answer.meta.reason, "binding_instance_home_mismatch");
});

test("a receipt that is not this capability's shape refuses to reconcile", (t) => {
  const h = home(t);
  const answer = retireSeat({ OATS_INSTANCE_HOME: h, OATS_META: JSON.stringify({ v: 9 }) });
  assert.equal(answer.meta.reason, "seat_receipt_unreadable");
});

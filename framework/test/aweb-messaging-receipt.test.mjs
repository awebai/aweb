import "../scripts/test-file-tmpdir.mjs";
// aweb.messaging's seat receipt (seat-binding r4 §5): {v, binding, steps}, published to the kernel
// frame by frame, each acknowledged before the next; steps only move forward; and the largest
// receipt this profile can reach is measured to fit one frame before anything is sent.
import test from "node:test";
import assert from "node:assert/strict";
import { STEPS, artifactRefs, initialReceipt, receiptFits, receiptPublisher, withStep } from "../oats-package/capabilities/aweb-messaging/lib/receipt.mjs";

const HASH = "b".repeat(64);
const UUID = "0b6f0f5e-6a0e-4c4b-9a52-2c3a4f1b7d10";
const binding = { binding_id: UUID, instance_home: "/srv/acme/agents/dev/instances/dev-1" };

test("the steps are r4's ten, in order", () => {
  assert.deepEqual(STEPS, ["create", "invite", "request", "receive", "approve", "import", "admit", "certificate", "connect", "wake"]);
});

test("a fresh receipt holds the binding and every step unstarted", () => {
  const r = initialReceipt(binding);
  assert.equal(r.v, 1);
  assert.deepEqual(r.binding, binding);
  assert.deepEqual(Object.keys(r.steps), STEPS);
  for (const s of STEPS) assert.deepEqual(r.steps[s], { state: "unstarted" });
});

test("each step's public files have fixed names under the instance home's artifact directory", () => {
  const refs = artifactRefs(binding.instance_home);
  assert.equal(refs.dir, "/srv/acme/agents/dev/instances/dev-1/.aweb-seat-binding-v1");
  assert.equal(refs.intent("create"), `${refs.dir}/01-intent.json`);
  assert.equal(refs.result("wake"), `${refs.dir}/10-result.json`);
});

test("a step moves unstarted -> intended -> done and never back", () => {
  const intent = { path: "/x/01-intent.json", sha256: HASH }, result = { path: "/x/01-result.json", sha256: HASH };
  const r0 = initialReceipt(binding);
  const r1 = withStep(r0, "create", { state: "intended", attempt_key: UUID, intent });
  assert.deepEqual(r0.steps.create, { state: "unstarted" }, "the earlier receipt is not changed");
  const r2 = withStep(r1, "create", { state: "done", attempt_key: UUID, intent, result });
  assert.equal(r2.steps.create.state, "done");
  assert.throws(() => withStep(r2, "create", { state: "intended", attempt_key: UUID, intent }), /create.*done.*intended/);
  assert.throws(() => withStep(r1, "create", { state: "unstarted" }), /create.*intended.*unstarted/);
  assert.throws(() => withStep(r1, "create", { state: "done", attempt_key: "other", intent, result }), /attempt_key/);
  assert.throws(() => withStep(r0, "launch", { state: "unstarted" }), /no step launch/);
});

test("the publisher sends seq 1, 2, … and waits for each ack before returning", () => {
  const wire = [];
  const acks = [];
  const publish = receiptPublisher({ write: (line) => { wire.push(line); acks.push(JSON.parse(line).seq); }, readAck: () => ({ seq: acks.shift() }) });
  const r = initialReceipt(binding);
  publish(r);
  publish(withStep(r, "create", { state: "intended", attempt_key: UUID, intent: { path: "/x", sha256: HASH } }));
  assert.deepEqual(wire.map((l) => JSON.parse(l).seq), [1, 2]);
  for (const l of wire) assert.ok(l.endsWith("\n") && l.indexOf("\n") === l.length - 1);
});

test("an ack for another frame, or none, stops the publisher", () => {
  const wrong = receiptPublisher({ write: () => {}, readAck: () => ({ seq: 7 }) });
  assert.throws(() => wrong(initialReceipt(binding)), /ack for frame 7, not 1/);
  const closed = receiptPublisher({ write: () => {}, readAck: () => null });
  assert.throws(() => closed(initialReceipt(binding)), /no ack for frame 1/);
});

test("a frame over the kernel's bound is never written", () => {
  const wire = [];
  const publish = receiptPublisher({ write: (l) => wire.push(l), readAck: () => ({ seq: 1 }) });
  assert.throws(() => publish({ v: 1, binding: { pad: "x".repeat(17000) }, steps: {} }), /over 16384 bytes/);
  assert.deepEqual(wire, []);
});

test("the budget is the all-done receipt at frame 21, and a binding too large for it refuses", () => {
  assert.equal(receiptFits(binding).ok, true);
  const huge = { ...binding, pad: "x".repeat(15000) };
  const answer = receiptFits(huge);
  assert.equal(answer.ok, false);
  assert.match(answer.message, /frame 21/);
});

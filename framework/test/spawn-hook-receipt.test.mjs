// A capability's spawn hook that publishes its receipt as it goes (`"spawnReceipt": true`): frames on
// fd 3, the kernel's acks on fd 4, each frame durably in the home's marker before its ack.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { v2Deployment } from "./helpers/v2-deployment.mjs";

/** The fixture's publisher: one frame per step, each sent only after the previous ack was read, and
 *  the ledger (outside the home) written only after the `intended` ack. A control file in the
 *  deployment's agents directory picks a misbehaviour. It records, before anything else, whether it
 *  was handed fd 3 and fd 4. */
const PUBLISHER = `import { appendFileSync, existsSync, fstatSync, readSync, writeSync } from "node:fs";
import { spawn } from "node:child_process";
import { join } from "node:path";
const root = process.env.OATS_ROOT, control = (n) => existsSync(join(root, n));
// Node opens descriptors of its own from 3 up (pipes on macOS, an epoll and event fds on Linux),
// never a socket; the kernel's fd 3 and fd 4 are each a socket (libuv's socketpair for a "pipe").
const open = (fd) => { try { return fstatSync(fd).isSocket(); } catch { return false; } };
appendFileSync(join(root, "fds.jsonl"), JSON.stringify({ capability: process.env.OATS_CAPABILITY, fd3: open(3), fd4: open(4) }) + "\\n");
if (control("legacy-answer")) { console.log(JSON.stringify({ meta: { legacy: true }, brief: "legacy" })); process.exit(0); }
const ack = () => {
  let s = ""; const b = Buffer.alloc(1);
  while (!s.endsWith("\\n")) { if (readSync(4, b, 0, 1, null) === 0) throw new Error("ack channel closed"); s += b.toString("utf8"); }
  return JSON.parse(s);
};
const send = (seq, receipt) => {
  writeSync(3, JSON.stringify({ seq, receipt }) + "\\n");
  const a = ack();
  if (a.seq !== seq) throw new Error("ack for " + a.seq + ", not " + seq);
};
// Frames the kernel refuses: each is sent, and the hook waits for an ack that never comes.
if (control("malformed")) { writeSync(3, "not json\\n"); ack(); }
if (control("out-of-order")) { writeSync(3, JSON.stringify({ seq: 2, receipt: { step: "intended" } }) + "\\n"); ack(); }
if (control("over-length")) { writeSync(3, JSON.stringify({ seq: 1, receipt: { pad: "x".repeat(17000) } }) + "\\n"); ack(); }
if (control("duplicate")) { send(1, { step: "first" }); writeSync(3, JSON.stringify({ seq: 1, receipt: { step: "second" } }) + "\\n"); ack(); }
send(1, { step: "intended" });
appendFileSync(join(root, "ledger"), process.env.OATS_INSTANCE + "\\n");
if (control("hang")) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 600000);
send(2, { step: "done", at: 1 });
// A process of the hook's group that keeps fd 3 once the hook has exited.
if (control("leak")) spawn("sleep", ["60"], { stdio: ["ignore", "ignore", "ignore", 3] }).unref();
if (control("fail")) { console.log(JSON.stringify({ warning: "the step broke", ...(control("final-other") ? { meta: { step: "other" } } : {}) })); process.exit(3); }
console.log(JSON.stringify(control("final-equal") ? { meta: { at: 1, step: "done" } } : control("final-other") ? { meta: { step: "other" } } : { brief: "receipt published" }));
`;

/** The retire hook: what it was handed, the receipt it undoes from. */
const RETIRE = `import { appendFileSync } from "node:fs"; import { join } from "node:path";
appendFileSync(join(process.env.OATS_ROOT, "retire.jsonl"), JSON.stringify({ instance: process.env.OATS_INSTANCE, meta: JSON.parse(process.env.OATS_META) }) + "\\n");
`;

function deployment(t, { spawnReceipt = true } = {}) {
  const manifest = { hooks: { spawn: { command: "publish.mjs", required: true }, retire: "retire.mjs" }, ...(spawnReceipt ? { spawnReceipt: true } : {}) };
  return v2Deployment({ souls: { dev: { soul: { work: "directory", capabilities: { "test.rcpt": { from: "here" } } } } },
    capabilities: { "test.rcpt": { manifest, files: { "publish.mjs": PUBLISHER, "retire.mjs": RETIRE } } }, t });
}
const spawn = (fx, name, env = {}) => fx.cli(["spawn", "dev", "--name", name, "--no-launch", "--json"], { env });
/** A spawn with control files in place, removed after it. */
function spawnWith(fx, name, controls, env) {
  for (const c of controls) writeFileSync(join(fx.root, c), "");
  try { return spawn(fx, name, env); } finally { for (const c of controls) rmSync(join(fx.root, c)); }
}
const sha256 = (text) => createHash("sha256").update(text).digest("hex");
const homeOf = (fx, name) => join(fx.root, "dev", "instances", name);
const record = (fx, name) => JSON.parse(readFileSync(join(homeOf(fx, name), "instance.json"), "utf8"));
const lines = (fx, file) => existsSync(join(fx.root, file)) ? readFileSync(join(fx.root, file), "utf8").trim().split("\n").filter(Boolean) : [];

test("an opted-in spawn hook publishes on fd 3, reads acks on fd 4, and its last acknowledged receipt is the record's meta", async (t) => {
  const fx = deployment(t);
  const r = spawn(fx, "dev-a");
  assert.equal(r.status, 0, r.stderr + r.stdout);
  assert.deepEqual(lines(fx, "fds.jsonl").map((l) => JSON.parse(l)), [{ capability: "test.rcpt", fd3: true, fd4: true }]);
  assert.deepEqual(lines(fx, "ledger"), ["dev-a"]);
  assert.deepEqual(record(fx, "dev-a").capabilityMeta, { "test.rcpt": { step: "done", at: 1 } });
  assert.equal(existsSync(join(homeOf(fx, "dev-a"), ".oats-rollback-incomplete.json")), false, "the spawn's marker is gone once its record is written");
});

test("a hook that has not opted in is handed no fd 3 and no fd 4, and keeps its last-line meta", async (t) => {
  const fx = deployment(t, { spawnReceipt: false });
  writeFileSync(join(fx.root, "legacy-answer"), "");
  const r = spawn(fx, "dev-b");
  assert.equal(r.status, 0, r.stderr + r.stdout);
  assert.deepEqual(lines(fx, "fds.jsonl").map((l) => JSON.parse(l)), [{ capability: "test.rcpt", fd3: false, fd4: false }]);
  assert.deepEqual(record(fx, "dev-b").capabilityMeta, { "test.rcpt": { legacy: true } });
  rmSync(join(fx.root, "legacy-answer"));
});

test("hook-receipt is a kernel feature", (t) => {
  const fx = deployment(t);
  const r = fx.cli(["version", "--json"]);
  assert.equal(r.status, 0, r.stderr);
  assert.ok(r.json().features.includes("hook-receipt"));
});

/** The answer of a spawn whose receipt contract broke: refused with E_REQUIRED_HOOK_FAILED, naming
 *  the receipt contract, the hook a required failure with contract "receipt", the spawn rolled back
 *  with its retire hook handed the committed receipt (`retired`: its meta, or none for no hook). */
function brokeReceipt(fx, name, r, message, retired) {
  assert.equal(r.status, 1, r.stdout + r.stderr);
  const { error } = r.json();
  assert.equal(error.code, "E_REQUIRED_HOOK_FAILED", error.message);
  assert.match(error.message, /test\.rcpt spawn receipt contract: /);
  assert.match(error.message, message);
  assert.match(error.message, /spawn rolled back/);
  assert.deepEqual(error.details, { hooks: [{ capability: "test.rcpt", ok: false, required: true, log: null, contract: "receipt" }] });
  assert.deepEqual(lines(fx, "retire.jsonl").map((l) => JSON.parse(l)).filter((x) => x.instance === name).map((x) => x.meta), [retired]);
  assert.equal(existsSync(homeOf(fx, name)), false, "the home is gone");
}

test("a frame the kernel refuses (not JSON, out of order, over 16 KiB, a seq again) is never written or acknowledged: a required failure, its group ended, the committed receipt to retire", async (t) => {
  const fx = deployment(t);
  const big = JSON.stringify({ seq: 1, receipt: { pad: "x".repeat(17000) } });
  const cases = [
    ["malformed", `not JSON; sha256 ${sha256("not json")}`, {}],
    ["out-of-order", `seq 2 out of order, after 0; sha256 ${sha256(JSON.stringify({ seq: 2, receipt: { step: "intended" } }))}`, {}],
    ["over-length", `over 16384 bytes; sha256 ${sha256(big)}`, {}],
    ["duplicate", `seq 1 again, after 1; sha256 ${sha256(JSON.stringify({ seq: 1, receipt: { step: "second" } }))}`, { step: "first" }],
  ];
  for (const [control, why, retired] of cases) {
    const name = `dev-${control}`;
    const r = spawnWith(fx, name, [control]);
    brokeReceipt(fx, name, r, new RegExp(`refused a receipt frame \\(${why.replace(/[()]/g, "\\$&")}\\): nothing of it was written or acknowledged, and its process group was ended`), retired);
  }
  assert.deepEqual(lines(fx, "ledger"), [], "no frame was acknowledged that permits the effect");
});

test("the hook's last-line meta: left out keeps the committed receipt, the same JSON value changes nothing, any other is a broken receipt contract and retire gets the committed receipt", async (t) => {
  const fx = deployment(t);
  let r = spawnWith(fx, "dev-equal", ["final-equal"]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(record(fx, "dev-equal").capabilityMeta, { "test.rcpt": { step: "done", at: 1 } });
  r = spawnWith(fx, "dev-other", ["final-other"]);
  brokeReceipt(fx, "dev-other", r, /its last line answered a meta that is not its committed receipt, which is kept/, { step: "done", at: 1 });
  r = spawnWith(fx, "dev-fail-other", ["fail", "final-other"]);
  brokeReceipt(fx, "dev-fail-other", r, /the step broke; its last line answered a meta that is not its committed receipt, which is kept/, { step: "done", at: 1 });
});

test("a failed hook that published a receipt is a failed hook as declared, its retire handed the committed receipt", async (t) => {
  const fx = deployment(t);
  const r = spawnWith(fx, "dev-fail", ["fail"]);
  assert.equal(r.status, 1, r.stdout + r.stderr);
  const { error } = r.json();
  assert.equal(error.code, "E_REQUIRED_HOOK_FAILED");
  assert.match(error.message, /test\.rcpt spawn hook \(declared required\): the step broke/);
  assert.deepEqual(error.details, { hooks: [{ capability: "test.rcpt", ok: false, required: true, log: null }] });
  assert.deepEqual(lines(fx, "retire.jsonl").map((l) => JSON.parse(l).meta), [{ step: "done", at: 1 }]);
});

test("at its time limit the hook's group is ended, a broken receipt contract, and the committed receipt kept", async (t) => {
  const fx = deployment(t);
  const r = spawnWith(fx, "dev-hang", ["hang"], { OATS_TEST_RECEIPT_HOOK_TIMEOUT_MS: "1500" });
  brokeReceipt(fx, "dev-hang", r, /timed out after 2 s; its process group was ended/, { step: "intended" });
});

test("a process of the hook's group that keeps fd 3 once the hook exited 0: the group is ended, a broken receipt contract, the receipt kept", async (t) => {
  const fx = deployment(t);
  const started = Date.now();
  const r = spawnWith(fx, "dev-leak", ["leak"]);
  brokeReceipt(fx, "dev-leak", r, /its process group still had members after it exited; the group was ended/, { step: "done", at: 1 });
  assert.ok(Date.now() - started < 30_000, "the spawn returned within the drain, not when the leftover process ended");
});

test("a kernel that cannot read its own process scope refuses a capability that publishes its spawn receipt, before any hook", { skip: process.platform !== "darwin" && "only macOS reads its scope with a tool a fixture can take away (Linux reads /proc)" }, async (t) => {
  const fx = deployment(t);
  const r = spawn(fx, "dev-noscope", { OATS_TEST_SYSTEM_TOOL_DIRS: mkdtempSync(join(fx.base, "no-tools-")) });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  const { error } = r.json();
  assert.equal(error.code, "E_CAPABILITY_INCOMPATIBLE", error.message);
  assert.match(error.message, /test\.rcpt publishes its spawn receipt, and this kernel cannot read its own process scope/);
  assert.deepEqual(lines(fx, "fds.jsonl"), [], "the hook never ran");
  assert.equal(existsSync(homeOf(fx, "dev-noscope")), false);
});

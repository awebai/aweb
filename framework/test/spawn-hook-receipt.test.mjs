import "../scripts/test-file-tmpdir.mjs";
// A capability's spawn hook that publishes its receipt as it goes (`"spawnReceipt": true`): frames on
// fd 3, the kernel's acks on fd 4, each frame durably in the home's marker before its ack.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { CLI, git, v2Deployment } from "./helpers/v2-deployment.mjs";
import { contentDigest } from "../lib/remote.mjs";
import { writeLock } from "../lib/packages.mjs";
import { runFaulted, startGated } from "./helpers/fs-gate-preload.mjs";
import { FAKE_CAPABILITY, providerDeployment } from "./helpers/session-provider-fixture.mjs";
import { processStartToken, thisScope } from "../lib/worktree-hooks.mjs";
import { spawn as spawnChild } from "node:child_process";
import { waitUntil } from "./helpers/host-fixture.mjs";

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
if (control("legacy-answer")) { console.log(JSON.stringify({ meta: { legacy: true }, brief: "legacy" })); process.exit(control("fail") ? 3 : 0); }
const ack = () => {
  let s = ""; const b = Buffer.alloc(1);
  while (!s.endsWith("\\n")) { if (readSync(4, b, 0, 1, null) === 0) throw new Error("ack channel closed"); s += b.toString("utf8"); }
  return JSON.parse(s);
};
// \`<instance>.sending-<seq>\` before each frame and \`<instance>.hook-done\` before the last line: what a
// test's fault gate is armed by, so that it counts the kernel's calls from that moment.
const mark = (what) => appendFileSync(join(root, process.env.OATS_INSTANCE + "." + what), "");
const send = (seq, receipt) => {
  mark("sending-" + seq);
  writeSync(3, JSON.stringify({ seq, receipt }) + "\\n");
  // The hook's own death around an ack (T11): before it reads ack n, or once it has, before effect n.
  if (seq === 1 && control("die-before-ack")) process.kill(process.pid, "SIGKILL");
  const a = ack();
  if (seq === 1 && control("die-after-ack")) process.kill(process.pid, "SIGKILL");
  if (a.seq !== seq) throw new Error("ack for " + a.seq + ", not " + seq);
};
// Frames the kernel refuses: each is sent, and the hook waits for an ack that never comes.
if (control("malformed")) { writeSync(3, "not json\\n"); ack(); }
if (control("out-of-order")) { writeSync(3, JSON.stringify({ seq: 2, receipt: { step: "intended" } }) + "\\n"); ack(); }
if (control("over-length")) { writeSync(3, JSON.stringify({ seq: 1, receipt: { pad: "x".repeat(17000) } }) + "\\n"); ack(); }
if (control("duplicate")) { send(1, { step: "first" }); writeSync(3, JSON.stringify({ seq: 1, receipt: { step: "second" } }) + "\\n"); ack(); }
send(1, { step: "intended" });
// Effect 1 in flight (T12): its ack read, the effect started and not finished.
if (control("slow-effect")) { appendFileSync(join(root, process.env.OATS_INSTANCE + ".effect-started"), String(process.pid)); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 600000); }
appendFileSync(join(root, "ledger"), process.env.OATS_INSTANCE + "\\n");
if (control("hang")) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 600000);
send(2, { step: "done", at: 1 });
// A process of the hook's group that keeps fd 3 once the hook has exited.
if (control("leak")) spawn("sleep", ["60"], { stdio: ["ignore", "ignore", "ignore", 3] }).unref();
// A member of the hook's group that outlives SIGKILL: a zombie whose parent, in a group of its own in
// the hook's session, never reaps it (no kernel seam: the group the kernel signals really survives).
if (control("zombie")) {
  const ready = join(root, process.env.OATS_INSTANCE + ".zombie");
  spawn("perl", ["-e", 'my $g = getpgrp(); setpgrp(0, 0) or die "setpgrp: $!"; my $z = fork(); if (!$z) { setpgrp(0, $g) or die "join: $!"; exit 0; } select(undef, undef, undef, 0.3); open(my $f, ">", "$ARGV[0].tmp") or die; print $f "$$ $z"; close($f); rename("$ARGV[0].tmp", $ARGV[0]); exec("sleep", "120");', ready], { stdio: "ignore" }).unref();
  for (const t0 = Date.now(); !existsSync(ready) && Date.now() - t0 < 10000;) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
}
mark("hook-done");
if (control("fail")) { console.log(JSON.stringify({ warning: "the step broke", ...(control("final-other") ? { meta: { step: "other" } } : {}) })); process.exit(3); }
console.log(JSON.stringify(control("final-equal") ? { meta: { at: 1, step: "done" } } : control("final-other") ? { meta: { step: "other" } } : { brief: "receipt published" }));
`;

/** The retire hook: what it was handed, the receipt it undoes from. */
const RETIRE = `import { appendFileSync, existsSync, readFileSync } from "node:fs"; import { join } from "node:path";
const started = join(process.env.OATS_ROOT, process.env.OATS_INSTANCE + ".effect-started");
let hookAlive = null;
if (existsSync(started)) { try { process.kill(Number(readFileSync(started, "utf8")), 0); hookAlive = true; } catch (e) { hookAlive = e.code === "EPERM"; } }
appendFileSync(join(process.env.OATS_ROOT, "retire.jsonl"), JSON.stringify({ instance: process.env.OATS_INSTANCE, meta: JSON.parse(process.env.OATS_META), ...(hookAlive === null ? {} : { hookAlive }) }) + "\\n");
if (existsSync(join(process.env.OATS_ROOT, "retire-fail"))) process.exit(1);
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

test("inspect reads a receipt capability's compatibility as any other's: the receipt refusals are never a version-floor failure", async (t) => {
  const fx = deployment(t);
  assert.equal(spawn(fx, "dev-inspect").status, 0);
  const r = fx.cli(["inspect", "--home", homeOf(fx, "dev-inspect"), "--json"]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const { result } = r.json();
  const row = result.capabilities.find((c) => c.id === "test.rcpt");
  assert.equal(row.compatibility.ok, true, JSON.stringify(row.compatibility));
  assert.equal((result.problems || []).some((p) => p.code === "capability-incompatible"), false, JSON.stringify(result.problems));
});

test("the version-range refusal of the same code keeps its fields: capability, range, kernel and from, no why", async (t) => {
  const fx = v2Deployment({ souls: { dev: { soul: { work: "directory", capabilities: { "test.rcpt": { from: "here" } } } } },
    capabilities: { "test.rcpt": { manifest: { compatibility: { oats: ">=999.0.0" }, hooks: { spawn: { command: "publish.mjs", required: true } }, spawnReceipt: true }, files: { "publish.mjs": PUBLISHER } } }, t });
  const r = spawn(fx, "dev-range");
  assert.equal(r.status, 1, r.stdout + r.stderr);
  const { error } = r.json();
  assert.equal(error.code, "E_CAPABILITY_INCOMPATIBLE", error.message);
  assert.match(error.message, /test\.rcpt requires oats >=999\.0\.0/);
  assert.deepEqual(Object.keys(error.details).sort(), ["capability", "from", "kernel", "range"], JSON.stringify(error.details));
  assert.deepEqual({ capability: error.details.capability, range: error.details.range }, { capability: "test.rcpt", range: ">=999.0.0" });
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
  brokeReceipt(fx, "dev-other", r, /its last line answered a meta that is not the receipt its marker holds, which is kept/, { step: "done", at: 1 });
  r = spawnWith(fx, "dev-fail-other", ["fail", "final-other"]);
  brokeReceipt(fx, "dev-fail-other", r, /the step broke; its last line answered a meta that is not the receipt its marker holds, which is kept/, { step: "done", at: 1 });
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
  assert.deepEqual(error.details, { capability: "test.rcpt", why: "process-scope" });
  assert.deepEqual(lines(fx, "fds.jsonl"), [], "the hook never ran");
  assert.equal(existsSync(homeOf(fx, "dev-noscope")), false);
});

// ---- a kernel killed, a sync that fails: what the marker holds, and what retire does with it ----

const markerOf = (fx, name) => join(homeOf(fx, name), ".oats-rollback-incomplete.json");
const readMarker = (fx, name) => JSON.parse(readFileSync(markerOf(fx, name), "utf8"));
const retired = (fx, name) => lines(fx, "retire.jsonl").map((l) => JSON.parse(l)).filter((x) => x.instance === name).map((x) => x.meta);

test("the kernel killed with frame 1 durably in the marker and not acknowledged (T10, T10a): the hook dispatches nothing, and retire is handed frame 1", async (t) => {
  const fx = deployment(t);
  const r = spawn(fx, "dev-t10", { OATS_TEST_PROVIDER_DIE_AT: "receipt:committed" });
  assert.equal(r.signal ?? r.status, r.signal ? "SIGKILL" : 137, r.stdout + r.stderr);
  const marker = readMarker(fx, "dev-t10");
  assert.deepEqual(marker.cleanup.capabilityMeta, { "test.rcpt": { step: "intended" } });
  assert.deepEqual(Object.keys(marker.inProgress).filter((k) => k.startsWith("hook")).sort(), ["hookPgid", "hookScope", "hookStart"]);
  assert.deepEqual(marker.inProgress.hookScope, thisScope(), "the group is recorded with this process scope");
  const rr = fx.cli(["retire", "dev-t10", "--json"]);
  assert.equal(rr.status, 0, rr.stdout + rr.stderr);
  assert.deepEqual(retired(fx, "dev-t10"), [{ step: "intended" }]);
  assert.deepEqual(lines(fx, "ledger"), [], "an effect no ack permitted was never dispatched");
  assert.equal(existsSync(homeOf(fx, "dev-t10")), false);
});

test("the kernel killed once the hook's group is recorded, before any frame is committed (T10a, T14): the hook's ack read meets EOF, and retire is handed {}", async (t) => {
  const fx = deployment(t);
  const r = spawn(fx, "dev-t14", { OATS_TEST_PROVIDER_DIE_AT: "receipt:group-recorded" });
  assert.equal(r.signal ?? r.status, r.signal ? "SIGKILL" : 137, r.stdout + r.stderr);
  const marker = readMarker(fx, "dev-t14");
  assert.equal(Object.hasOwn(marker.cleanup.capabilityMeta, "test.rcpt"), false, "no receipt before the first commit");
  assert.equal(typeof marker.inProgress.hookPgid, "number");
  const rr = fx.cli(["retire", "dev-t14", "--json"]);
  assert.equal(rr.status, 0, rr.stdout + rr.stderr);
  assert.deepEqual(retired(fx, "dev-t14"), [{}]);
  assert.deepEqual(lines(fx, "ledger"), []);
});

test("a recorded group from another process scope (a home moved, T21): retire sends no signal, runs no hook, removes nothing, and names the group", async (t) => {
  const fx = deployment(t);
  const r = spawn(fx, "dev-t21", { OATS_TEST_PROVIDER_DIE_AT: "receipt:committed" });
  assert.equal(r.signal ?? r.status, r.signal ? "SIGKILL" : 137, r.stdout + r.stderr);
  const marker = readMarker(fx, "dev-t21");
  marker.inProgress.hookScope = { ...marker.inProgress.hookScope, boot: "another-boot" };
  writeFileSync(markerOf(fx, "dev-t21"), JSON.stringify(marker, null, 2) + "\n");
  const before = readFileSync(markerOf(fx, "dev-t21"));
  const rr = fx.cli(["retire", "dev-t21", "--json"]);
  assert.notEqual(rr.status, 0, rr.stdout + rr.stderr);
  assert.match(rr.json().error.message, new RegExp(`do not signal process group ${marker.inProgress.hookPgid} here`));
  assert.deepEqual(retired(fx, "dev-t21"), [], "no retire hook ran");
  assert.deepEqual(readFileSync(markerOf(fx, "dev-t21")), before, "the marker and its receipt are unchanged");
});

test("frame 1's file sync fails before its rename (T22b): no ack, no effect, a broken receipt contract naming the sync, and retire is handed what the marker held before, {}", async (t) => {
  const fx = deployment(t);
  const name = "dev-t22b";
  const sending = join(fx.root, `${name}.sending-1`);
  const gateDir = join(fx.base, "faults-t22b");
  const run = startGated([CLI, "spawn", "dev", "--name", name, "--no-launch", "--json"], { cwd: fx.dep, env: fx.env, gateDir,
    gates: [
      { name: "group", fn: "writeFileSync", prefix: "", contains: '"hookPgid":' },
      { name: "frame", fn: "writeFileSync", prefix: "", contains: '"step": "intended"', when: "after" },
      { name: "filesync", fn: "fsyncSync", prefix: "", armed: join(gateDir, "frame.entered"), throws: "EIO" },
    ] });
  try {
    // The hook can announce frame 1 before the kernel syncs the group marker. Force that order.
    await run.waitGate("group");
    await waitUntil(() => existsSync(sending), "the hook announces frame 1 before the kernel syncs its group marker");
    run.release("group");
    // The durable writer syncs this descriptor immediately after writing the frame's bytes.
    await run.waitGate("frame");
    assert.equal(run.entered("filesync"), false, "the group marker sync did not take the fault");
    run.release("frame");
    const { code, stdout, stderr, timedOut } = await run.done;
    assert.deepEqual(timedOut, []);
    assert.equal(run.entered("filesync"), true, "frame 1's file sync took the fault");
    const result = { status: code, stdout, stderr, json: () => JSON.parse(stdout.trim().split("\n").pop()) };
    brokeReceipt(fx, name, result, /receipt frame 1 was not committed: the marker's file sync failed \(EIO\), before its rename: the marker is as it was; it was not acknowledged, and its process group was ended/, {});
  } finally {
    await run.finish();
  }
  assert.deepEqual(lines(fx, "ledger"), []);
});

test("frame 2's directory sync fails after its rename (T22c1): no ack, no effect 2; the living kernel's compensation is handed frame 2, what the marker shows", async (t) => {
  const fx = deployment(t);
  const r = runFaulted([CLI, "spawn", "dev", "--name", "dev-t22c", "--no-launch", "--json"], { cwd: fx.dep, env: fx.env, gateDir: join(fx.base, "faults-t22c"),
    gates: [{ name: "dirsync", fn: "fsyncSync", prefix: "", armed: join(fx.root, "dev-t22c.sending-2"), nth: 2, throws: "EIO" }] });
  assert.deepEqual(r.fired, ["dirsync"]);
  brokeReceipt(fx, "dev-t22c", r, /receipt frame 2 was not committed: the marker's directory sync failed \(EIO\), after its rename: the marker may hold frame 2 or frame 1; it was not acknowledged/, { step: "done", at: 1 });
  assert.deepEqual(lines(fx, "ledger"), ["dev-t22c"], "effect 1 only: its ack came before");
});

for (const [lost, meta] of [[false, { step: "done", at: 1 }], [true, { step: "intended" }]]) {
  test(`frame 2's directory sync fails and the kernel is killed before anything else (T22c${lost ? "2: the rename lost, the marker holds frame 1" : "1: the marker holds frame 2"}): no retry and no rename back; after the restart retire completes from the marker`, async (t) => {
    const fx = deployment(t);
    const name = lost ? "dev-t22c2" : "dev-t22c1";
    const r = runFaulted([CLI, "spawn", "dev", "--name", name, "--no-launch", "--json"], { cwd: fx.dep, env: { ...fx.env, OATS_TEST_PROVIDER_DIE_AT: "receipt:not-committed" }, gateDir: join(fx.base, `faults-${name}`),
      gates: [{ name: "dirsync", fn: "fsyncSync", prefix: "", armed: join(fx.root, `${name}.sending-2`), nth: 2, throws: "EIO" }] });
    assert.deepEqual(r.fired, ["dirsync"]);
    assert.equal(r.signal, "SIGKILL", r.stdout + r.stderr);
    const marker = readMarker(fx, name);
    assert.deepEqual(marker.cleanup.capabilityMeta, { "test.rcpt": { step: "done", at: 1 } }, "the rename was made, once: the marker shows frame 2");
    if (lost) {
      // What a host crash may leave of a rename whose directory was never synced: the frame before.
      marker.cleanup.capabilityMeta["test.rcpt"] = { step: "intended" };
      writeFileSync(markerOf(fx, name), JSON.stringify(marker, null, 2) + "\n");
    }
    const rr = fx.cli(["retire", name, "--json"]);
    assert.equal(rr.status, 0, rr.stdout + rr.stderr);
    assert.deepEqual(retired(fx, name), [meta]);
    assert.deepEqual(lines(fx, "ledger"), [name], "effect 1 only");
  });
}

test("a home on a session provider refuses a capability that publishes its spawn receipt, by name, before any hook (T23)", async (t) => {
  const fx = providerDeployment(t, {
    souls: { dev: { soul: { capabilities: { [FAKE_CAPABILITY]: { from: "here" }, "test.rcpt": { from: "here" } } } } },
    capabilities: { "test.rcpt": { manifest: { hooks: { spawn: { command: "publish.mjs", required: true }, retire: "retire.mjs" }, spawnReceipt: true }, files: { "publish.mjs": PUBLISHER, "retire.mjs": RETIRE } } },
  });
  const r = fx.cli(["spawn", "dev", "--name", "dev-t23", "--backend", "fake", "--launch-config", "claude", "--no-launch", "--json"]);
  assert.equal(r.status, 1, r.stdout + r.stderr);
  const { error } = r.json();
  assert.equal(error.code, "E_CAPABILITY_INCOMPATIBLE", error.message);
  assert.match(error.message, /test\.rcpt publishes its spawn receipt to the kernel that runs its spawn hook in its own process tree; a home on session provider \S+ is not run so/);
  assert.deepEqual(error.details, { capability: "test.rcpt", why: "placement", backend: "fake" });
  assert.deepEqual(lines(fx, "fds.jsonl"), [], "the receipt hook never ran");
  assert.deepEqual(fx.hooks("spawn"), [], "no spawn hook ran");
  assert.equal(existsSync(homeOf(fx, "dev-t23")), false);
});

/** One hook in both modes: with fd 3 and fd 4 it publishes its receipt and its last line repeats
 *  it; without, its last line answers it. Every other answer is the same in both. */
const BOTH = `import { fstatSync, readSync, writeSync } from "node:fs";
const receipt = { instance: process.env.OATS_INSTANCE, step: "done" };
let published = false;
try { published = fstatSync(3).isSocket() && fstatSync(4).isSocket(); } catch { /* legacy */ }
if (published) {
  writeSync(3, JSON.stringify({ seq: 1, receipt }) + "\\n");
  let s = ""; const b = Buffer.alloc(1);
  while (!s.endsWith("\\n")) { if (readSync(4, b, 0, 1, null) === 0) process.exit(9); s += b.toString("utf8"); }
}
console.log(JSON.stringify({ meta: receipt, env: { TEST_X: "1" }, brief: "configured", warning: "a warning", launch: { claude: "--x" }, dialogClaims: "none" }));
`;

test("the same capability with and without spawnReceipt answers the same (T1), and each home has only its own receipt (T18)", async (t) => {
  const outcome = async (spawnReceipt) => {
    const manifest = { environment: ["TEST_X"], hooks: { spawn: { command: "both.mjs", required: true } }, ...(spawnReceipt ? { spawnReceipt: true } : {}) };
    const fx = v2Deployment({ souls: { dev: { soul: { work: "directory", capabilities: { "test.rcpt": { from: "here" } } } } },
      capabilities: { "test.rcpt": { manifest, files: { "both.mjs": BOTH } } }, t });
    const answers = ["dev-one", "dev-two"].map((name) => {
      const r = spawn(fx, name);
      assert.equal(r.status, 0, r.stdout + r.stderr);
      return r.json().result;
    });
    const rec = (name) => record(fx, name);
    for (const name of ["dev-one", "dev-two"]) assert.deepEqual(rec(name).capabilityMeta, { "test.rcpt": { instance: name, step: "done" } }, `${name} has its own receipt only`);
    // What a spawn of this capability decides, without what names the run (paths, times, ids).
    const pick = (o) => ({ capabilityMeta: o.capabilityMeta, dialogClaims: o.dialogClaims, hooks: o.launch?.hooks });
    const strip = (v) => JSON.parse(JSON.stringify(v).replaceAll(fx.base, "<base>"));
    const brief = readFileSync(join(homeOf(fx, "dev-one"), "TASK.md"), "utf8").split("\n").filter((l) => l.includes("configured"));
    return strip({ warnings: answers[0].warnings, brief, record: pick(rec("dev-one")), hooks: readFileSync(join(homeOf(fx, "dev-one"), ".oats-events.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l)).filter((e) => e.kind === "spawned").map((e) => e.data.hooks) });
  };
  const legacy = await outcome(false), published = await outcome(true);
  assert.deepEqual(published, legacy);
  // None of what is compared is vacuous: each answer of the hook is there in both.
  assert.ok(legacy.warnings.some((w) => w.includes("a warning")), JSON.stringify(legacy.warnings));
  assert.deepEqual(legacy.brief, ["- configured"]);
  assert.deepEqual(legacy.record.capabilityMeta, { "test.rcpt": { instance: "dev-one", step: "done" } });
  assert.deepEqual(legacy.record.dialogClaims, { "test.rcpt": "none" });
  assert.deepEqual(legacy.record.hooks.launch, { claude: "--x" });
  assert.deepEqual(legacy.record.hooks.env, { TEST_X: "1" });
  assert.equal(legacy.record.hooks.contributions.length, 1);
  assert.equal(legacy.hooks.flat().length, 1);
});

// ---- durability follows the data: a receipt-bearing home is one whose rows name a capability that
// publishes its spawn receipt; every write of its marker and of its record is durable ----

const ROW_KEYS_OF = (rows) => rows.find((row) => row.id === "test.rcpt");
const faulted = (fx, name, gates, env = {}) => runFaulted([CLI, "spawn", "dev", "--name", name, "--no-launch", "--json"], { cwd: fx.dep, env: { ...fx.env, ...env }, gateDir: join(fx.base, `faults-${name}`), gates });
const markerTmp = (fx, name) => `${markerOf(fx, name)}.tmp-`;
const recordTmp = (fx, name) => `${join(homeOf(fx, name), "instance.json")}.tmp-`;

test("the opt-in is recorded: the record's row and the marker's row carry spawnReceipt: true, and a capability that has not opted in carries no such member", async (t) => {
  const fx = deployment(t);
  assert.equal(spawn(fx, "dev-rows").status, 0);
  assert.equal(ROW_KEYS_OF(record(fx, "dev-rows").capabilityRuntime).spawnReceipt, true);
  const killed = spawn(fx, "dev-rows-marker", { OATS_TEST_PROVIDER_DIE_AT: "receipt:committed" });
  assert.equal(killed.signal ?? killed.status, killed.signal ? "SIGKILL" : 137, killed.stdout + killed.stderr);
  assert.equal(ROW_KEYS_OF(readMarker(fx, "dev-rows-marker").cleanup.capabilityRuntime).spawnReceipt, true);
  assert.equal(fx.cli(["retire", "dev-rows-marker", "--json"]).status, 0);
  const legacy = deployment(t, { spawnReceipt: false });
  writeFileSync(join(legacy.root, "legacy-answer"), "");
  assert.equal(spawn(legacy, "dev-plain").status, 0);
  assert.equal(Object.hasOwn(ROW_KEYS_OF(record(legacy, "dev-plain").capabilityRuntime), "spawnReceipt"), false);
});

test("every other home runs today's operations: its spawn syncs nothing and opens no directory it made", async (t) => {
  const fx = deployment(t, { spawnReceipt: false });
  writeFileSync(join(fx.root, "legacy-answer"), "");
  const name = "dev-control";
  const r = faulted(fx, name, [
    { name: "anysync", fn: "fsyncSync", prefix: "", throws: "EIO" },
    { name: "dirs", fn: "openSync", path: dirname(homeOf(fx, name)), throws: "EIO" },
  ]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.fired, []);
});

test("after its hook, a receipt-bearing spawn makes exactly five syncs: the marker's file and directory, the record's file and directory, and the directory once the marker is gone; nothing else (the event log, the baseline) is synced", async (t) => {
  const fx = deployment(t);
  const name = "dev-five";
  const armed = join(fx.root, `${name}.hook-done`);
  const r = faulted(fx, name, [{ name: "sixth", fn: "fsyncSync", prefix: "", armed, nth: 6, throws: "EIO" }]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.fired, []);
  const again = faulted(fx, `${name}-b`, [{ name: "fifth", fn: "fsyncSync", prefix: "", armed: join(fx.root, `${name}-b.hook-done`), nth: 5, throws: "EIO" }]);
  assert.deepEqual(again.fired, ["fifth"], "the fifth is the directory sync after the marker's removal");
});

test("the directories the spawn made for a receipt-bearing home are synced once, before any hook, up to the first one that already existed; when that fails no hook runs", async (t) => {
  const fx = deployment(t);
  let name = "dev-dirs-once";
  let r = faulted(fx, name, [{ name: "twice", fn: "openSync", path: dirname(homeOf(fx, name)), nth: 2, throws: "EIO" }]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.deepEqual(r.fired, [], "the home's parent is opened to be synced once");
  name = "dev-dirs-fail";
  r = faulted(fx, name, [{ name: "parent", fn: "openSync", path: dirname(homeOf(fx, name)), throws: "EIO" }]);
  assert.deepEqual(r.fired, ["parent"]);
  assert.equal(r.status, 1, r.stdout + r.stderr);
  const { error } = r.json();
  assert.equal(error.code, "E_SPAWN_FAILED", error.message);
  assert.match(error.message, /the directories made for its home could not be synced \(EIO\); no hook ran/);
  assert.equal(lines(fx, "fds.jsonl").length, 1, "only the first spawn's hook ran");
  assert.equal(existsSync(homeOf(fx, name)), false);
});

for (const [step, nth, what] of [[3, 3, "the record's file sync"], [4, 4, "the record's directory sync after its rename"], [5, 5, "the directory sync after the marker's removal"]]) {
  test(`at the commit point, ${what} fails: the spawn is rolled back and its retire hook is handed the receipt`, async (t) => {
    const fx = deployment(t);
    const name = `dev-commit-${step}`;
    const r = faulted(fx, name, [{ name: "sync", fn: "fsyncSync", prefix: "", armed: join(fx.root, `${name}.hook-done`), nth, throws: "EIO" }]);
    assert.deepEqual(r.fired, ["sync"]);
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.match(r.json().error.message, /EIO/);
    assert.deepEqual(retired(fx, name), [{ step: "done", at: 1 }]);
    assert.equal(existsSync(homeOf(fx, name)), false);
  });
}

test("the marker's rewrite after the hook fails its file or directory sync: the marker already holds the receipt, and the spawn completes", async (t) => {
  const fx = deployment(t);
  for (const nth of [1, 2]) {
    const name = `dev-posthook-${nth}`;
    const r = faulted(fx, name, [{ name: "sync", fn: "fsyncSync", prefix: "", armed: join(fx.root, `${name}.hook-done`), nth, throws: "EIO" }]);
    assert.deepEqual(r.fired, ["sync"]);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.deepEqual(record(fx, name).capabilityMeta, { "test.rcpt": { step: "done", at: 1 } });
  }
});

test("killed between the record's durable write and the marker's removal: both files are there, retire trusts the record (the marker holds the same receipt), and hands its retire hook the receipt", async (t) => {
  const fx = deployment(t);
  const name = "dev-both";
  const r = spawn(fx, name, { OATS_TEST_PROVIDER_DIE_AT: "spawn:record-replaced" });
  assert.equal(r.signal ?? r.status, r.signal ? "SIGKILL" : 137, r.stdout + r.stderr);
  assert.deepEqual(record(fx, name).capabilityMeta, { "test.rcpt": { step: "done", at: 1 } });
  assert.deepEqual(readMarker(fx, name).cleanup.capabilityMeta, { "test.rcpt": { step: "done", at: 1 } });
  const rr = fx.cli(["retire", name, "--json"]);
  assert.equal(rr.status, 0, rr.stdout + rr.stderr);
  assert.deepEqual(retired(fx, name), [{ step: "done", at: 1 }]);
  assert.equal(existsSync(homeOf(fx, name)), false);
});

test("a quarantined marker's retry rewrite goes through the marker's writer: renamed for every home, and durable only for a receipt-bearing one", async (t) => {
  for (const spawnReceipt of [true, false]) {
    const fx = deployment(t, { spawnReceipt });
    if (!spawnReceipt) writeFileSync(join(fx.root, "legacy-answer"), "");
    const name = `dev-retry-${spawnReceipt}`;
    writeFileSync(join(fx.root, "fail"), "");
    writeFileSync(join(fx.root, "retire-fail"), "");
    const r = spawn(fx, name);
    rmSync(join(fx.root, "fail"));
    assert.equal(r.status, 1, r.stdout + r.stderr);
    const before = { ino: statSync(markerOf(fx, name)).ino, bytes: readFileSync(markerOf(fx, name), "utf8") };
    // Armed once this retire's own retire hook has run: the next sync is the rewrite's, if it syncs.
    rmSync(join(fx.root, "retire.jsonl"));
    const rr = runFaulted([CLI, "retire", name, "--json"], { cwd: fx.dep, env: fx.env, gateDir: join(fx.base, `faults-retry-${spawnReceipt}`),
      gates: [{ name: "filesync", fn: "fsyncSync", prefix: "", armed: join(fx.root, "retire.jsonl"), throws: "EIO" }] });
    assert.notEqual(rr.status, 0, rr.stdout + rr.stderr);
    if (spawnReceipt) {
      assert.deepEqual(rr.fired, ["filesync"], "the rewrite of a receipt-bearing marker syncs its file");
      assert.deepEqual({ ino: statSync(markerOf(fx, name)).ino, bytes: readFileSync(markerOf(fx, name), "utf8") }, before, "a failed file sync leaves the marker as it was");
      assert.notEqual(fx.cli(["retire", name, "--json"]).status, 0);
    } else assert.deepEqual(rr.fired, [], "no other home's rewrite syncs");
    assert.notEqual(statSync(markerOf(fx, name)).ino, before.ino, "the marker was renamed over, never written in place");
    assert.match(readFileSync(markerOf(fx, name), "utf8"), /"lastRetryAt"/);
  }
});

test("the lineage repair never writes a receipt-bearing record in place: when its rename fails the relink fails with a warning, and the record is as it was; any other record keeps today's fallback", async (t) => {
  for (const spawnReceipt of [true, false]) {
    const fx = deployment(t, { spawnReceipt });
    if (!spawnReceipt) writeFileSync(join(fx.root, "legacy-answer"), "");
    assert.equal(spawn(fx, "dev-p").status, 0);
    const child = fx.cli(["spawn", "dev", "--name", "dev-c", "--parent", "dev-p", "--no-launch", "--json"]);
    assert.equal(child.status, 0, child.stdout + child.stderr);
    const path = join(homeOf(fx, "dev-c"), "instance.json");
    const before = readFileSync(path, "utf8");
    assert.equal(JSON.parse(before).parentInstance, "dev-p", "fixture premise: the child names its parent");
    const rr = runFaulted([CLI, "retire", "dev-p", "--json"], { cwd: fx.dep, env: fx.env, gateDir: join(fx.base, `faults-lineage-${spawnReceipt}`),
      gates: [{ name: "rename", fn: "renameSync", prefix: recordTmp(fx, "dev-c"), throws: "EIO" }] });
    assert.deepEqual(rr.fired, ["rename"]);
    assert.equal(rr.status, 0, rr.stdout + rr.stderr);
    // (retire's JSON answer is its result, printed whole.)
    const result = JSON.parse(rr.stdout);
    if (spawnReceipt) {
      assert.equal(readFileSync(path, "utf8"), before, "the receipt-bearing record was not written");
      assert.equal(result.relinked, undefined);
      assert.ok((result.warnings || []).some((w) => /dev-c: its record names dev-p, and was not relinked: the atomic write of a record that carries a spawn receipt failed \(EIO\), and such a record is never written in place/.test(w)), JSON.stringify(result.warnings));
    } else {
      assert.equal(Object.hasOwn(JSON.parse(readFileSync(path, "utf8")), "parentInstance"), false, "the fallback wrote it in place");
      assert.deepEqual(result.relinked, [{ instance: "dev-c" }]);
    }
  }
});

test("the directory fallback of a quarantine follows the marker's writer: durable for a receipt-bearing home, as before for any other", async (t) => {
  for (const spawnReceipt of [true, false]) {
    const fx = deployment(t, { spawnReceipt });
    if (!spawnReceipt) writeFileSync(join(fx.root, "legacy-answer"), "");
    const name = `dev-fallback-${spawnReceipt}`;
    writeFileSync(join(fx.root, "fail"), "");
    writeFileSync(join(fx.root, "retire-fail"), "");
    const fallback = join(realpathSync(fx.root), "dev", "instances", `.oats-directory-rollback-${name}.json`);
    const armed = join(fx.root, "retire.jsonl");
    // Once the compensation's retire hook has run: a receipt-bearing marker's first sync is the primary
    // write's file sync (its rename then fails), and its second the fallback's.
    const r = faulted(fx, name, [
      { name: "primary", fn: "renameSync", prefix: markerTmp(fx, name), armed, throws: "EIO" },
      { name: "fallbacksync", fn: "fsyncSync", prefix: "", armed, nth: 2, throws: "EIO" },
    ]);
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.deepEqual(r.fired, spawnReceipt ? ["primary", "fallbacksync"] : ["primary"]);
    if (spawnReceipt) assert.match(r.json().error.message, /cleanup descriptor could not be stored: EIO/);
    else {
      assert.match(r.json().error.message, /cleanup descriptor retained at /);
      assert.equal(existsSync(fallback), true);
    }
  }
});

// ---- quiescence (finding A): a receipt's hook group is never taken as stopped without proof ----

const groupAlive = (pgid) => { try { process.kill(-pgid, 0); return true; } catch (e) { return e.code === "EPERM"; } };
const aliveProcess = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === "EPERM"; } };

test("a receipt hook's group that survives SIGTERM and SIGKILL: a required failure that keeps the group's record and the receipt in the marker, runs no retire hook and removes nothing; retire refuses while the group still has members, and completes once it is gone", async (t) => {
  const fx = deployment(t);
  const name = "dev-survivor";
  const r = spawnWith(fx, name, ["zombie"]);
  const [parent] = readFileSync(join(fx.root, `${name}.zombie`), "utf8").split(" ").map(Number);
  fx.beforeCleanup(() => { try { process.kill(parent, "SIGKILL"); } catch { /* gone */ } });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  const { error } = r.json();
  assert.equal(error.code, "E_REQUIRED_HOOK_FAILED", error.message);
  const marker = readMarker(fx, name);
  const pgid = marker.inProgress.hookPgid;
  assert.equal(typeof pgid, "number", "the group's record is kept in the marker");
  assert.equal(groupAlive(pgid), true, "fixture premise: the group still has a member");
  assert.match(error.message, new RegExp(`test\\.rcpt spawn receipt contract: its process group still had members after it exited; its process group ${pgid} survived SIGTERM and SIGKILL and still runs`));
  assert.match(error.message, new RegExp(`no retire hook was run and nothing was removed: the home is retained at .*${name} with the group's record and the receipt in its marker; end process group ${pgid} by hand \\(kill -KILL -- -${pgid}\\), then retire ${name}`));
  assert.equal(error.details.unconfirmed, true);
  assert.deepEqual(error.details.hooks, [{ capability: "test.rcpt", ok: false, required: true, log: null, contract: "receipt" }]);
  assert.deepEqual(marker.cleanup.capabilityMeta, { "test.rcpt": { step: "done", at: 1 } });
  assert.deepEqual(retired(fx, name), [], "no retire hook ran");
  assert.equal(existsSync(join(homeOf(fx, name), "instance.json")), true, "nothing was removed");

  const before = readFileSync(markerOf(fx, name));
  const refused = fx.cli(["retire", name, "--json"]);
  assert.notEqual(refused.status, 0, refused.stdout + refused.stderr);
  const e = refused.json().error;
  assert.equal(e.code, "E_LIFECYCLE_BUSY", e.message);
  assert.match(e.message, new RegExp(`the spawn hook process group ${pgid} that an interrupted spawn left still has members though its leader is gone: whether it is still that hook's cannot be told, and this home bears a spawn receipt; nothing was retired`));
  assert.deepEqual(retired(fx, name), []);
  assert.deepEqual(readFileSync(markerOf(fx, name)), before, "the marker and its receipt are unchanged");

  process.kill(parent, "SIGKILL");
  await waitUntil(() => !groupAlive(pgid), "the group to be gone once its member's parent is", 10000);
  const rr = fx.cli(["retire", name, "--json"]);
  assert.equal(rr.status, 0, rr.stdout + rr.stderr);
  assert.deepEqual(retired(fx, name), [{ step: "done", at: 1 }]);
  assert.equal(existsSync(homeOf(fx, name)), false);
});

/** A group whose leader is gone and whose member lives: `{ pgid, hookStart, member }`, recorded while
 *  its leader ran. The member is ended when the test is. */
async function leaderlessGroup(fx) {
  const leader = spawnChild("sh", ["-c", "sleep 120 </dev/null >/dev/null 2>&1 & echo $!; read x"], { detached: true, stdio: ["pipe", "pipe", "ignore"] });
  let out = "";
  leader.stdout.on("data", (c) => { out += c; });
  await waitUntil(() => out.includes("\n"), "the group's member to start", 10000);
  const member = Number(out.trim());
  fx.beforeCleanup(() => { try { process.kill(member, "SIGKILL"); } catch { /* gone */ } });
  const hookStart = processStartToken(leader.pid);
  const exited = new Promise((resolve) => leader.on("exit", resolve));
  leader.stdin.end("\n");
  await exited;
  assert.equal(groupAlive(leader.pid), true, "fixture premise: the group outlived its leader");
  return { pgid: leader.pid, hookStart, member };
}

test("retire of a receipt-bearing home whose recorded group still has members though its leader is gone refuses as an unreadable one does, and --force is the operator's act, never evidence: every other home keeps today's warning", async (t) => {
  // A receipt-bearing home's marker, of a spawn killed once its hook's group was recorded.
  const fx = deployment(t);
  const killed = spawn(fx, "dev-unverified", { OATS_TEST_PROVIDER_DIE_AT: "receipt:group-recorded" });
  assert.equal(killed.signal ?? killed.status, killed.signal ? "SIGKILL" : 137, killed.stdout + killed.stderr);
  const group = await leaderlessGroup(fx);
  const inProgress = { ...readMarker(fx, "dev-unverified").inProgress, hookPgid: group.pgid, hookStart: group.hookStart, hookScope: thisScope() };
  const place = (f, name) => writeFileSync(markerOf(f, name), JSON.stringify({ ...readMarker(f, name), inProgress }, null, 2) + "\n");
  place(fx, "dev-unverified");

  const before = readFileSync(markerOf(fx, "dev-unverified"));
  const r = fx.cli(["retire", "dev-unverified", "--json"]);
  assert.notEqual(r.status, 0, r.stdout + r.stderr);
  const { error } = r.json();
  assert.equal(error.code, "E_LIFECYCLE_BUSY", error.message);
  assert.match(error.message, new RegExp(`the spawn hook process group ${group.pgid} that an interrupted spawn left still has members though its leader is gone`));
  assert.match(error.message, new RegExp(`check process group ${group.pgid} by hand: if it is that hook's, end it \\(kill -KILL -- -${group.pgid}\\) and retire again; if it is not, run \`oats retire dev-unverified --force\``));
  assert.deepEqual(retired(fx, "dev-unverified"), [], "no retire hook ran");
  assert.deepEqual(readFileSync(markerOf(fx, "dev-unverified")), before, "nothing was written");
  assert.equal(aliveProcess(group.member), true, "the group was not signalled");

  const forced = fx.cli(["retire", "dev-unverified", "--force", "--json"]);
  assert.equal(forced.status, 0, forced.stdout + forced.stderr);
  const warnings = JSON.parse(forced.stdout).warnings || [];
  assert.ok(warnings.some((w) => w.includes(`retired with --force although the spawn hook process group ${group.pgid} that an interrupted spawn left still has members though its leader is gone; it was not signalled, and nothing shows that it stopped`)), JSON.stringify(warnings));
  assert.deepEqual(retired(fx, "dev-unverified"), [{}]);
  assert.equal(aliveProcess(group.member), true, "--force signals nothing either");

  // Every other home: the same marker, rows without a receipt, keeps today's warning and retires.
  const other = deployment(t, { spawnReceipt: false });
  writeFileSync(join(other.root, "legacy-answer"), "");
  writeFileSync(join(other.root, "fail"), "");
  writeFileSync(join(other.root, "retire-fail"), "");
  assert.equal(spawn(other, "dev-plain-unverified").status, 1);
  rmSync(join(other.root, "retire-fail"));
  place(other, "dev-plain-unverified");
  const plain = other.cli(["retire", "dev-plain-unverified", "--json"]);
  assert.equal(plain.status, 0, plain.stdout + plain.stderr);
  assert.ok((JSON.parse(plain.stdout).warnings || []).some((w) => w.includes(`hook process group ${group.pgid} was not signalled: its leader exited`)), plain.stdout);
  assert.equal(aliveProcess(group.member), true);
});

// ---- the hook's own death and the kernel's death around an effect (T11, T12, T13): the kernel's half ----

for (const [control, what] of [["die-before-ack", "T11: killed after sending frame 1, before reading its ack"], ["die-after-ack", "T11, T13: killed once it read ack 1, before effect 1"]]) {
  test(`the hook ${what}: the receipt the marker holds, frame 1, is kept and handed to the retire hook; the effect is the capability's to reconcile`, async (t) => {
    const fx = deployment(t);
    const name = `dev-${control}`;
    const r = spawnWith(fx, name, [control]);
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.equal(r.json().error.code, "E_REQUIRED_HOOK_FAILED");
    assert.deepEqual(retired(fx, name), [{ step: "intended" }]);
    assert.deepEqual(lines(fx, "ledger"), [], "effect 1 was never made");
    assert.equal(existsSync(homeOf(fx, name)), false);
  });
}

test("the kernel killed while effect 1 is in flight (T12): retire ends the recorded group before any retire hook runs, hands it frame 1, and nothing is sent again", async (t) => {
  const fx = deployment(t);
  const name = "dev-t12";
  writeFileSync(join(fx.root, "slow-effect"), "");
  const kernel = spawnChild(process.execPath, [CLI, "spawn", "dev", "--name", name, "--no-launch", "--json"], { cwd: fx.dep, env: fx.env, stdio: "ignore" });
  const exited = new Promise((resolve) => kernel.on("close", resolve));
  const started = join(fx.root, `${name}.effect-started`);
  await waitUntil(() => existsSync(started) && readFileSync(started, "utf8").length > 0, "effect 1 to start", 60000);
  const hook = Number(readFileSync(started, "utf8"));
  fx.beforeCleanup(() => { try { process.kill(hook, "SIGKILL"); } catch { /* gone */ } });
  kernel.kill("SIGKILL");
  await exited;
  rmSync(join(fx.root, "slow-effect"));
  assert.equal(aliveProcess(hook), true, "fixture premise: the hook outlived its kernel, inside effect 1");
  const marker = readMarker(fx, name);
  assert.deepEqual(marker.cleanup.capabilityMeta, { "test.rcpt": { step: "intended" } });
  const rr = fx.cli(["retire", name, "--json"]);
  assert.equal(rr.status, 0, rr.stdout + rr.stderr);
  assert.deepEqual(lines(fx, "retire.jsonl").map((l) => JSON.parse(l)).filter((x) => x.instance === name).map(({ meta, hookAlive }) => ({ meta, hookAlive })), [{ meta: { step: "intended" }, hookAlive: false }], "the group was ended before the retire hook ran, and it was handed frame 1");
  assert.deepEqual(lines(fx, "ledger"), [], "effect 1 never completed, and nothing was sent again");
  assert.deepEqual(lines(fx, `${name}.sending-2`), [], "frame 2 was never sent");
  assert.equal(existsSync(homeOf(fx, name)), false);
});

test("retire of a receipt-bearing home whose recorded group survives SIGTERM and SIGKILL (T21c): no retire hook, nothing removed, the marker and its receipt kept, the group named", async (t) => {
  // What survives SIGKILL here is a group whose leader exited and was not reaped: its parent is this
  // process, which reaps only from its event loop, and the retire below is run synchronously.
  const probe = spawnChild("sleep", ["600"], { detached: true, stdio: "ignore" });
  const probeExit = new Promise((resolve) => probe.on("exit", resolve));
  process.kill(probe.pid, "SIGKILL");
  for (const t0 = Date.now(); Date.now() - t0 < 200;) { /* no event loop turn: the probe stays unreaped */ }
  const zombieIsAMember = groupAlive(probe.pid);
  await probeExit;
  if (!zombieIsAMember) { t.skip("on this host an unreaped leader does not keep its group: nothing can stand in for a group that survives SIGKILL"); return; }

  const fx = deployment(t);
  const name = "dev-t21c";
  const killed = spawn(fx, name, { OATS_TEST_PROVIDER_DIE_AT: "receipt:committed" });
  assert.equal(killed.signal ?? killed.status, killed.signal ? "SIGKILL" : 137, killed.stdout + killed.stderr);
  const leader = spawnChild("sleep", ["600"], { detached: true, stdio: "ignore" });
  fx.beforeCleanup(() => { try { process.kill(-leader.pid, "SIGKILL"); } catch { /* gone */ } });
  const marker = readMarker(fx, name);
  writeFileSync(markerOf(fx, name), JSON.stringify({ ...marker, inProgress: { ...marker.inProgress, hookPgid: leader.pid, hookStart: processStartToken(leader.pid), hookScope: thisScope() } }, null, 2) + "\n");
  const before = readFileSync(markerOf(fx, name));
  const r = fx.cli(["retire", name, "--json"]);
  assert.equal(groupAlive(leader.pid), true, "the group still had a member when the retire returned");
  assert.notEqual(r.status, 0, r.stdout + r.stderr);
  const { error } = r.json();
  assert.equal(error.code, "E_RUNTIME_QUIESCE_FAILED", error.message);
  assert.match(error.message, new RegExp(`process group ${leader.pid} that an interrupted spawn left could not be ended \\(it survived SIGTERM and SIGKILL, and still runs\\); no session was stopped, no retire hook was run and nothing was removed`));
  assert.deepEqual(retired(fx, name), [], "no retire hook ran");
  assert.deepEqual(readFileSync(markerOf(fx, name)), before, "the marker and its receipt are kept");
  assert.deepEqual(readMarker(fx, name).cleanup.capabilityMeta, { "test.rcpt": { step: "intended" } });
});

// ---- an upgrade of a stopped home: the record's rows still carry the opt-in, and a receipt-bearing
// home's record is durable through the upgrade's swap and through its undo ----

/** A package of one capability, at `version`: skills only and no hook (stateless), or with
 *  `upgradeHook` an upgrade hook that adopts every move, which an undo needs. */
const acmePackage = (version, { upgradeHook = false } = {}) => ({
  "oats-package/oats-package.json": { json: { package: "acme.pkg", version, capabilities: ["capabilities/acme.one"] } },
  "oats-package/capabilities/acme.one/oats.json": { json: { capability: "acme.one", version, description: "Fixture capability", skills: ["skills"], ...(upgradeHook ? { hooks: { upgrade: "upgrade.mjs" } } : {}) } },
  "oats-package/capabilities/acme.one/skills/acme.one/SKILL.md": `---\nname: acme.one\ndescription: fixture\n---\n${version}`,
  ...(upgradeHook ? { "oats-package/capabilities/acme.one/upgrade.mjs": `console.log(JSON.stringify(process.env.OATS_UPGRADE_PHASE === "plan" ? { adopt: true } : { meta: { version: ${JSON.stringify(version)} } }));\n` } : {}),
});
function lockPackage(fx, version) {
  writeLock(fx.dep, { lockfileVersion: 3, packages: { "acme.pkg": { source: `git:${fx.key}@main`, url: fx.ref, path: "oats-package", version,
    commit: git(fx.member, "rev-parse", "HEAD"), integrity: contentDigest(join(fx.member, "oats-package")), capabilities: ["acme.one"] } } });
}
/** A deployment whose soul has the receipt capability (or, with `spawnReceipt: false`, the same
 *  capability without the opt-in) and the package's stateless capability, with homes `names` spawned
 *  at 1.0.0 and the package then moved to 2.0.0: each home has one move to make. */
function upgradeDeployment(t, names, { spawnReceipt = true, upgradeHook = false } = {}) {
  const manifest = { hooks: { spawn: { command: "publish.mjs", required: true }, retire: "retire.mjs" }, ...(spawnReceipt ? { spawnReceipt: true } : {}) };
  const fx = v2Deployment({ souls: { dev: { soul: { work: "directory", capabilities: { "oats.core": "off", "test.rcpt": { from: "here" }, "acme.one": { from: "package" } } } } },
    capabilities: { "test.rcpt": { manifest, files: { "publish.mjs": PUBLISHER, "retire.mjs": RETIRE } } }, files: acmePackage("1.0.0", { upgradeHook }), t });
  if (!spawnReceipt) writeFileSync(join(fx.root, "legacy-answer"), "");
  fx.commit({ "oats-workspace.yaml": { yaml: { schemaVersion: 2, name: "fixture", members: [fx.ref], defaults: { knowledge: "none", messaging: "none", tasks: "none" }, packages: { "acme.pkg": `git:${fx.key}@main` } } } });
  lockPackage(fx, "1.0.0");
  for (const name of names) { const r = spawn(fx, name); assert.equal(r.status, 0, r.stdout + r.stderr); }
  fx.commit(acmePackage("2.0.0", { upgradeHook }));
  lockPackage(fx, "2.0.0");
  return fx;
}
/** `oats instance upgrade` of `name` (with `undo`, its undo), planned, then applied with `gates`.
 *  The answer's `again(gates, attempt)` applies the same plan with the same key: a retry. */
function upgradeWith(fx, name, gates, { undo = false } = {}) {
  const plan = fx.cli(["instance", "upgrade", name, ...(undo ? ["--undo"] : []), "--plan", "--json"]);
  assert.equal(plan.status, 0, plan.stdout + plan.stderr);
  const key = `${name}${undo ? "-undo" : ""}`, receiptFile = join(homeOf(fx, name), ".oats", `upgrade-receipt.${key}.json`);
  const apply = (gates, attempt, armed) => runFaulted([CLI, "instance", "upgrade", name, ...(undo ? ["--undo"] : []), "--plan-revision", plan.json().result.planRevision, "--idempotency-key", key, "--json"],
    { cwd: fx.dep, env: fx.env, gateDir: join(fx.base, `faults-upgrade-${key}-${attempt}`), gates: gates.map((g) => ({ ...(armed ? { armed: receiptFile } : {}), ...g })) });
  return { ...apply(gates, 0, true), receiptFile, again: (gates, attempt) => apply(gates, attempt, false) };
}
const stagingOf = (fx, name) => readdirSync(join(homeOf(fx, name), ".oats")).filter((n) => n.startsWith(".staging-upgrade-")).map((n) => join(homeOf(fx, name), ".oats", n));
const rcptRow = (fx, name) => ROW_KEYS_OF(record(fx, name).capabilityRuntime);

test("an upgrade of a stopped receipt-bearing home, and its undo, keep the record's row and the receipt, and each writes the record durably: the record before, its backup's bytes and directories, the record staged, the home's directory once it is in", async (t) => {
  const fx = upgradeDeployment(t, ["dev-up"], { upgradeHook: true });
  const before = record(fx, "dev-up");
  assert.equal(rcptRow(fx, "dev-up").spawnReceipt, true);
  for (const undo of [false, true]) {
    const r = upgradeWith(fx, "dev-up", [{ name: "eighth", fn: "fsyncSync", prefix: "", nth: 8, throws: "EIO" }], { undo });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.equal(r.json().result.status, "complete");
    assert.deepEqual(r.fired, [], "seven syncs, and no more");
    assert.equal(rcptRow(fx, "dev-up").spawnReceipt, true, `the ${undo ? "undo's" : "upgrade's"} rows carry the opt-in`);
    assert.deepEqual(record(fx, "dev-up").capabilityMeta["test.rcpt"], before.capabilityMeta["test.rcpt"], "the receipt is the record's still");
  }
  const third = upgradeDeployment(t, ["dev-up-3"]);
  const r = upgradeWith(third, "dev-up-3", [{ name: "seventh", fn: "fsyncSync", prefix: "", nth: 7, throws: "EIO" }]);
  assert.deepEqual(r.fired, ["seventh"], "the seventh is the home's directory, once the record is in");
});

test("a sync of the upgrade's swap that fails rolls the record back durably: the original, whole, and the receipt's row, a synced copy of the backup put back, the directory synced after it, and only then the backup gone", async (t) => {
  const fx = upgradeDeployment(t, ["dev-rb", "dev-rb-2"]);
  const original = readFileSync(join(homeOf(fx, "dev-rb"), "instance.json")), original2 = readFileSync(join(homeOf(fx, "dev-rb-2"), "instance.json"));
  const rolled = upgradeWith(fx, "dev-rb", [{ name: "dirsync", fn: "fsyncSync", prefix: "", nth: 7, throws: "EIO" }, { name: "tenth", fn: "fsyncSync", prefix: "", nth: 10, throws: "EIO" }]);
  assert.deepEqual(rolled.fired, ["dirsync"], "the rollback makes two syncs, and no more");
  assert.notEqual(rolled.status, 0, rolled.stdout + rolled.stderr);
  assert.notEqual(rolled.json().error.code, "E_UPGRADE_PARTIAL", "no hook ran: the move rolls back whole");
  assert.deepEqual(readFileSync(join(homeOf(fx, "dev-rb"), "instance.json")), original, "the original record, byte for byte");
  assert.equal(rcptRow(fx, "dev-rb").spawnReceipt, true);
  // The restore's own directory sync fails: the backup, the witness, is kept with the staging and
  // the receipt, and a retry restores again, whole and synced: two syncs, and no more.
  const second = upgradeWith(fx, "dev-rb-2", [{ name: "dirsync", fn: "fsyncSync", prefix: "", nth: 7, throws: "EIO" }, { name: "ninth", fn: "fsyncSync", prefix: "", nth: 9, throws: "EIO" }, { name: "tenth", fn: "fsyncSync", prefix: "", nth: 10, throws: "EIO" }]);
  assert.deepEqual(second.fired, ["dirsync", "ninth"], "the rollback made its two syncs, the home's directory last, and no more");
  assert.equal(second.json().error.code, "E_MATERIALIZE_HOME", second.stdout + second.stderr);
  assert.equal(second.json().error.details.rolledBack, false);
  assert.deepEqual(readFileSync(join(homeOf(fx, "dev-rb-2"), "instance.json")), original2, "the original record is in");
  const [kept] = stagingOf(fx, "dev-rb-2");
  assert.deepEqual(readFileSync(join(kept, "previous", "instance.json")), original2, "the witness is kept, the restore not known durable");
  const done = second.again([{ name: "third", fn: "fsyncSync", prefix: "", nth: 3, throws: "EIO" }], 1);
  assert.deepEqual(done.fired, [], "the retry's restore: the copy's bytes and the home's directory, and no more");
  assert.equal(done.json().error.details.rolledBack, true, done.stdout + done.stderr);
  assert.deepEqual(readFileSync(join(homeOf(fx, "dev-rb-2"), "instance.json")), original2);
  assert.equal(rcptRow(fx, "dev-rb-2").spawnReceipt, true);
  assert.deepEqual(stagingOf(fx, "dev-rb-2"), [], "the staging goes only once the restore is durable");
  assert.ok(!existsSync(second.receiptFile));
});

test("a rollback whose restore is never made durable keeps the witness and is never resumed forward: each retry rolls back, retained and reported while the sync fails, and once it holds, the original record, durably", async (t) => {
  const fx = upgradeDeployment(t, ["dev-rb-kept"]);
  const home = homeOf(fx, "dev-rb-kept"), original = readFileSync(join(home, "instance.json")), mode = statSync(join(home, "instance.json")).mode;
  const kept = (answer, what) => {
    assert.notEqual(answer.status, 0, answer.stdout + answer.stderr);
    assert.match(answer.json().error.message, /cannot fully roll back materialization; staging retained/, what);
    const [staging, ...more] = stagingOf(fx, "dev-rb-kept");
    assert.deepEqual(more, []);
    assert.deepEqual(readFileSync(join(staging, "previous", "instance.json")), original, `${what}: the original record is kept as the witness`);
    assert.ok(existsSync(r.receiptFile), `${what}: the upgrade's receipt is kept`);
    const journal = JSON.parse(readFileSync(join(staging, ".materialize-transaction.json"), "utf8"));
    assert.equal(journal.direction, "rollback", `${what}: the journal records the rollback, so nothing resumes forward`);
    assert.notEqual(journal.operations.find((row) => row.label === "instance.json").phase, "restored", `${what}: the record is not counted restored`);
  };
  // The swap's directory sync (7) and the restore's after its rename (9) fail: the restore is in the
  // home, never durably, and the attempt makes one rollback pass (no eleventh sync).
  const r = upgradeWith(fx, "dev-rb-kept", [7, 9, 11].map((nth) => ({ name: `dirsync${nth}`, fn: "fsyncSync", prefix: "", nth, throws: "EIO" })));
  assert.deepEqual(r.fired, ["dirsync7", "dirsync9"]);
  kept(r, "the first attempt");
  // A retry is never resumed forward over it: it rolls back, and its restore's directory sync (its
  // second sync) fails again, so it is retained and reported again.
  const again = r.again([{ name: "dirsync", fn: "fsyncSync", prefix: "", nth: 2, throws: "EIO" }, { name: "fourth", fn: "fsyncSync", prefix: "", nth: 4, throws: "EIO" }], 1);
  assert.deepEqual(again.fired, ["dirsync"], "the retry restored from a synced copy, its directory sync failed, and it made no second pass");
  kept(again, "a retry whose sync fails");
  // Once the sync holds: the retry restores once more, two syncs and no more, and the move is
  // rolled back whole: the original record, the staging and the receipt gone.
  const done = r.again([{ name: "third", fn: "fsyncSync", prefix: "", nth: 3, throws: "EIO" }], 2);
  assert.deepEqual(done.fired, [], "the restore's file and the home's directory, and no more");
  assert.notEqual(done.status, 0, "the move is not made: the answer is its rollback");
  assert.match(done.json().error.message, /was rolled back/);
  assert.equal(done.json().error.details.rolledBack, true);
  assert.deepEqual(readFileSync(join(home, "instance.json")), original);
  assert.equal(statSync(join(home, "instance.json")).mode, mode, "with its mode, which the retirement baseline digests");
  assert.equal(rcptRow(fx, "dev-rb-kept").spawnReceipt, true);
  assert.deepEqual(stagingOf(fx, "dev-rb-kept"), []);
  assert.ok(!existsSync(r.receiptFile), "a move rolled back whole leaves no receipt");
  assert.match(readFileSync(join(home, ".agents", "skills", "acme.one", "SKILL.md"), "utf8"), /1\.0\.0$/, "the home's composition is the original's");
});

test("a forward-only upgrade whose swap's directory sync failed is placed only once a retry has synced the home's directory: a retry that cannot sync keeps it unplaced, the next completes", async (t) => {
  const fx = upgradeDeployment(t, ["dev-fwd"], { upgradeHook: true });
  const first = upgradeWith(fx, "dev-fwd", [{ name: "dirsync", fn: "fsyncSync", prefix: "", nth: 7, throws: "EIO" }]);
  assert.deepEqual(first.fired, ["dirsync"]);
  assert.equal(first.json().error.code, "E_UPGRADE_PARTIAL", first.stdout + first.stderr);
  // The record is renamed in, its directory unsynced: the retry's first sync is that directory's.
  const blocked = first.again([{ name: "retrysync", fn: "fsyncSync", prefix: "", throws: "EIO" }], 1);
  assert.deepEqual(blocked.fired, ["retrysync"], "the retry syncs the home's directory before it counts the record as placed");
  assert.equal(blocked.json().error.code, "E_UPGRADE_PARTIAL", blocked.stdout + blocked.stderr);
  const done = first.again([{ name: "second", fn: "fsyncSync", prefix: "", nth: 2, throws: "EIO" }], 2);
  assert.equal(done.status, 0, done.stdout + done.stderr);
  assert.equal(done.json().result.status, "complete");
  assert.deepEqual(done.fired, [], "one sync, the home's directory, and no more");
  assert.equal(rcptRow(fx, "dev-fwd").spawnReceipt, true);
  assert.deepEqual(stagingOf(fx, "dev-fwd"), []);
});

test("an upgrade of a home that bears no receipt runs today's operations: it syncs nothing", async (t) => {
  const fx = upgradeDeployment(t, ["dev-plain-up"], { spawnReceipt: false });
  const r = upgradeWith(fx, "dev-plain-up", [{ name: "anysync", fn: "fsyncSync", prefix: "", throws: "EIO", every: true }]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.equal(r.json().result.status, "complete");
  assert.deepEqual(r.fired, []);
  assert.equal(Object.hasOwn(rcptRow(fx, "dev-plain-up"), "spawnReceipt"), false);
});

test("the backup of a receipt-bearing record is durable before anything replaces the original: its bytes are synced before its rename, its directory after, and a failure of either leaves the original in the home with its mode", async (t) => {
  const fx = upgradeDeployment(t, ["dev-bk", "dev-bk-2"]);
  for (const [name, step] of [["dev-bk", "bytes"], ["dev-bk-2", "directory"]]) {
    const home = homeOf(fx, name), before = record(fx, name), mode = statSync(join(home, "instance.json")).mode;
    // The staging is named by the receipt's id (instance-upgrade.mjs `hash`); a wrong name would leave the gate unfired.
    const plan = fx.cli(["instance", "upgrade", name, "--plan", "--json"]).json().result;
    const id = createHash("sha256").update(JSON.stringify({ home, key: name, revision: plan.planRevision })).digest("hex").slice(0, 24);
    const previous = join(home, ".oats", `.staging-upgrade-${id}`, "previous");
    const r = upgradeWith(fx, name, [{ name: "backup", fn: "openSync", path: step === "bytes" ? join(previous, "instance.json.tmp") : previous, throws: "EIO" }]);
    assert.deepEqual(r.fired, ["backup"], `the backup's ${step} is synced`);
    assert.equal(r.json().ok, false);
    assert.deepEqual(record(fx, name), before, "the original is the record still");
    assert.equal(statSync(join(home, "instance.json")).mode, mode, "with its mode");
    assert.deepEqual(stagingOf(fx, name), [], "the move is rolled back whole");
  }
  // Forward-only: the witness is renamed in and its directory unsynced. A retry that finds it
  // already renamed syncs its directories before the row is backed, and the next one completes.
  const fwd = upgradeDeployment(t, ["dev-bk-fwd"], { upgradeHook: true }), name = "dev-bk-fwd", home = homeOf(fwd, name);
  const plan = fwd.cli(["instance", "upgrade", name, "--plan", "--json"]).json().result;
  const id = createHash("sha256").update(JSON.stringify({ home, key: name, revision: plan.planRevision })).digest("hex").slice(0, 24);
  const previous = join(home, ".oats", `.staging-upgrade-${id}`, "previous"), before = readFileSync(join(home, "instance.json"));
  const gate = [{ name: "witnessdir", fn: "openSync", path: previous, throws: "EIO" }];
  const first = upgradeWith(fwd, name, gate);
  assert.deepEqual(first.fired, ["witnessdir"]);
  assert.equal(first.json().error.code, "E_UPGRADE_PARTIAL", first.stdout + first.stderr);
  assert.ok(existsSync(join(previous, "instance.json")), "the witness is renamed in");
  assert.deepEqual(readFileSync(join(home, "instance.json")), before, "and the original not replaced");
  const blocked = first.again(gate, 1);
  assert.deepEqual(blocked.fired, ["witnessdir"], "the retry syncs the witness's directory before the row is backed");
  assert.equal(blocked.json().error.code, "E_UPGRADE_PARTIAL");
  assert.deepEqual(readFileSync(join(home, "instance.json")), before);
  const done = first.again([{ name: "never", fn: "openSync", path: join(previous, "instance.json.tmp"), throws: "EIO" }], 2);
  assert.deepEqual(done.fired, [], "no second copy of the witness");
  assert.equal(done.status, 0, done.stdout + done.stderr);
  assert.equal(done.json().result.status, "complete");
});

// A capability's spawn hook that publishes its receipt as it goes (`"spawnReceipt": true`): frames on
// fd 3, the kernel's acks on fd 4, each frame durably in the home's marker before its ack.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { v2Deployment } from "./helpers/v2-deployment.mjs";

/** The fixture's publisher: one frame per step, each sent only after the previous ack was read, and
 *  the ledger (outside the home) written only after the `intended` ack. A control file in the
 *  deployment's agents directory picks a misbehaviour. It records, before anything else, whether it
 *  was handed fd 3 and fd 4. */
const PUBLISHER = `import { appendFileSync, existsSync, fstatSync, readSync, writeSync } from "node:fs";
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
if (control("malformed")) { writeSync(3, "not json\\n"); ack(); }
send(1, { step: "intended" });
appendFileSync(join(root, "ledger"), process.env.OATS_INSTANCE + "\\n");
send(2, { step: "done", at: 1 });
console.log(JSON.stringify(control("final-equal") ? { meta: { at: 1, step: "done" } } : control("final-other") ? { meta: { step: "other" } } : { brief: "receipt published" }));
`;

function deployment(t, { spawnReceipt = true } = {}) {
  const manifest = { hooks: { spawn: { command: "publish.mjs", required: true } }, ...(spawnReceipt ? { spawnReceipt: true } : {}) };
  return v2Deployment({ souls: { dev: { soul: { work: "directory", capabilities: { "test.rcpt": { from: "here" } } } } },
    capabilities: { "test.rcpt": { manifest, files: { "publish.mjs": PUBLISHER } } }, t });
}
const spawn = (fx, name) => fx.cli(["spawn", "dev", "--name", name, "--no-launch", "--json"]);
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

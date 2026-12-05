// aweb.messaging's hook entry, run as the kernel runs it: `node bin/aweb-messaging.mjs <event>`,
// with the receipt channel on fd 3 and its acks on fd 4. The client is a stand-in script that
// answers the three reads; the entry under test is the real one.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const BIN = fileURLToPath(new URL("../oats-package/capabilities/aweb-messaging/bin/aweb-messaging.mjs", import.meta.url));
const sha = (b) => createHash("sha256").update(b).digest("hex");

// Answers by subcommand; resolve echoes the expected binding with the machine's key.
const CLIENT = `#!/usr/bin/env node
const { readFileSync, appendFileSync } = require("node:fs");
const argv = process.argv.slice(2);
appendFileSync(process.env.CLIENT_LOG, JSON.stringify(argv) + "\\n");
if (argv.includes("show-server")) { console.log(JSON.stringify({ status: "ok", team_id: "crew:acme.com", server_url: "https://app.acme.com/api", registry_url: "https://r.acme.com" })); process.exit(0); }
const f = JSON.parse(readFileSync(argv[argv.indexOf("--expected-binding-file") + 1], "utf8"));
if (f.mode === "resolve") { console.log(JSON.stringify({ surface: f.surface, mode: "resolve", binding: { ...f.expected, issuer: { ...f.expected.issuer, did_key: "did:key:z6MkM" } } })); process.exit(0); }
console.log(JSON.stringify({ surface: f.surface, mode: "check", stage: f.stage, binding_id: f.binding.binding_id }));
`;

function world(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "aweb-hook-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, "dev-1");
  mkdirSync(home);
  writeFileSync(join(home, "instance.json"), JSON.stringify({ resolutionRevision: "rev-1" }));
  const file = (n, text, mode) => { const p = join(root, n); writeFileSync(p, text); if (mode) chmodSync(p, mode); return [p, sha(text)]; };
  const [client, clientSha] = file("aweb", CLIENT, 0o755);
  const [enr, enrSha] = file("enrollment.json", "{}\n");
  const [mem, memSha] = file("membership.json", "{}\n");
  const settings = {
    enrollment_identity_home: join(root, "m"), enrollment_id: "did:aw:m", enrollment_domain: "acme.com",
    enrollment_registry_url: "https://r.acme.com", enrollment_person: "did:aw:p", enrollment_result: enr, enrollment_result_sha256: enrSha,
    client_path: client, client_sha256: clientSha, team_reader_home: join(root, "r"), team_admission_home: join(root, "o"),
    membership_handback: mem, membership_handback_sha256: memSha,
  };
  const origins = Object.fromEntries(Object.keys(settings).map((k) => [`/${k}`, { kind: "host", at: "oats-local.yaml" }]));
  const env = {
    PATH: process.env.PATH, CLIENT_LOG: join(root, "client.log"),
    OATS_INSTANCE_HOME: home, OATS_SOUL_ID: "acme/dev", OATS_DEFAULT_TEAM_ID: "crew:acme.com",
    OATS_SETTINGS: JSON.stringify(settings), OATS_SETTINGS_ORIGINS: JSON.stringify(origins),
  };
  return { root, home, env };
}

function runSpawnHook(env) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [BIN, "spawn"], { env, stdio: ["ignore", "pipe", "pipe", "pipe", "pipe"] });
    const frames = [];
    let out = "", err = "", pending = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (err += d));
    child.stdio[3].on("data", (d) => {
      pending += d;
      let i;
      while ((i = pending.indexOf("\n")) >= 0) {
        const frame = JSON.parse(pending.slice(0, i));
        pending = pending.slice(i + 1);
        frames.push(frame);
        child.stdio[4].write(JSON.stringify({ seq: frame.seq }) + "\n");
      }
    });
    child.on("close", (code) => resolve({ code, out, err, frames }));
  });
}

test("the spawn hook publishes frame 1 on fd 3, reads its ack on fd 4, and fails the spawn at create", async (t) => {
  const w = world(t);
  const r = await runSpawnHook(w.env);
  assert.notEqual(r.code, 0);
  assert.match(r.err, /seat_effect_guard_unavailable/);
  // The kernel shows an operator a failed hook's own diagnosis from its last stdout line's warning,
  // whole; without it the operator gets the hook's command line and a cut stderr.
  const last = JSON.parse(r.out.trim().split("\n").pop());
  assert.deepEqual(Object.keys(last), ["warning"]);
  assert.match(last.warning, /^aweb\.messaging: seat_effect_guard_unavailable: the seat stops before create/);
  assert.deepEqual(r.frames.map((f) => f.seq), [1]);
  assert.equal(r.frames[0].receipt.binding.issuer.did_key, "did:key:z6MkM");
});

test("the retire hook answers its outcome as the last JSON line", (t) => {
  const w = world(t);
  const r = spawnSync(process.execPath, [BIN, "retire"], { env: { ...w.env, OATS_META: "{}" }, encoding: "utf8" });
  assert.equal(r.status, 0);
  assert.deepEqual(JSON.parse(r.stdout.trim().split("\n").pop()), { meta: { retired: false, reason: "nothing-to-delete" } });
});

test("the readiness check answers one document for one request", (t) => {
  const w = world(t);
  const req = { schemaVersion: 1, phase: "check", slot: "messaging", capability: "aweb.messaging", settings: JSON.parse(w.env.OATS_SETTINGS), input: {} };
  const r = spawnSync(process.execPath, [BIN, "binding-check"], { env: w.env, input: JSON.stringify(req), encoding: "utf8" });
  assert.equal(r.status, 0);
  const answer = JSON.parse(r.stdout);
  assert.equal(answer.result.problems[0].code, "seat_effect_guard_unavailable");
});

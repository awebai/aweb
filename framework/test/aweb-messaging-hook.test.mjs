import "../scripts/test-file-tmpdir.mjs";
// aweb.messaging's hook entry, run as the kernel runs it: `node bin/aweb-messaging.mjs <event>`,
// with the receipt channel on fd 3 and its acks on fd 4. The client is a stand-in script that
// answers the reads, the checks and every guarded effect; the entry under test is the real one.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath, pathToFileURL } from "node:url";
import { join } from "node:path";
import { STANDING_PLUGIN } from "../lib/launch-prompt-fixtures.mjs";
import { claudeOptions, MESSAGES } from "../oats-package/capabilities/aweb-messaging/lib/unasked.mjs";

const BIN = fileURLToPath(new URL("../oats-package/capabilities/aweb-messaging/bin/aweb-messaging.mjs", import.meta.url));
const sha = (b) => createHash("sha256").update(b).digest("hex");

// Answers by subcommand; resolve echoes the expected binding with the machine's key, and create
// answers for the attempt and the exact bytes of its input.
const CLIENT = `#!/usr/bin/env node
const { createHash } = require("node:crypto");
const { readFileSync, appendFileSync, writeFileSync } = require("node:fs");
const argv = process.argv.slice(2);
appendFileSync(process.env.CLIENT_LOG, JSON.stringify(argv) + "\\n");
if (argv.includes("show-server")) { console.log(JSON.stringify({ status: "ok", team_id: "crew:acme.com", server_url: "https://app.acme.com/api", registry_url: "https://r.acme.com" })); process.exit(0); }
const bytes = readFileSync(argv[argv.indexOf("--expected-binding-file") + 1]);
const f = JSON.parse(bytes);
if (f.mode === "resolve") { console.log(JSON.stringify({ surface: f.surface, mode: "resolve", binding: { ...f.expected, issuer: { ...f.expected.issuer, did_key: "did:key:z6MkM" } } })); process.exit(0); }
if (f.mode === "check") { console.log(JSON.stringify({ surface: f.surface, mode: "check", stage: f.stage, binding_id: f.binding.binding_id })); process.exit(0); }
const stamp = { binding_id: f.binding.binding_id, attempt_key: f.call.attempt_key, intent_sha256: createHash("sha256").update(bytes).digest("hex") };
const op = f.call.operation;
if (op === "create") console.log(JSON.stringify({ surface: f.surface, mode: "effect", operation: "create", ...stamp, status: "created", seat: { did_key: "did:key:z6MkS" } }));
if (op === "invite") console.log(JSON.stringify({ invitation_id: "inv-1", ...stamp, status: "done" }));
if (op === "request") { writeFileSync(f.call.arguments.out, "{\\"request\\":1}\\n", { flag: "wx", mode: 0o600 }); console.log(JSON.stringify({ request_id: "req-1", ...stamp, status: "done" })); }
if (op === "receive" || op === "import") console.log(JSON.stringify({ ...stamp, status: "done" }));
if (op === "approve") process.stdout.write("{\\"response\\":1}\\n");
if (op === "admit") console.log(JSON.stringify({ surface: f.surface, mode: "effect", operation: "admit", ...stamp, status: "admitted", admission: { team_id: f.binding.team.id, registry_url: f.binding.team.registry_url, member_did_key: f.seat.did_key, certificate_id: "c-1", certificate_sha256: "c".repeat(64) }, registration: "current" }));
if (op === "fetch") console.log(JSON.stringify({ status: "installed", team_id: f.binding.team.id, alias: "dev-1", certificate_id: f.call.arguments.certificate_id, cert_path: "/seat/crew.pem", ...stamp }));
if (op === "connect") console.log(JSON.stringify({ status: "connected", team_id: f.call.arguments.team_id, alias: "dev-1", aweb_url: f.call.arguments.api_base, workspace_id: "ws-1", ...stamp }));
if (op === "wake") console.log(JSON.stringify({ status: "registered", home: f.binding.instance_home, identity_home: f.binding.seat_home, team_id: f.binding.team.id, delivery: f.binding.team.delivery.mode, runtime_delivery: f.binding.team.delivery.runtime_owner, ...stamp }));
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
    OATS_INSTANCE: "dev-1", OATS_INSTANCE_HOME: home, OATS_SOUL_ID: "acme/dev", OATS_DEFAULT_TEAM_ID: "crew:acme.com",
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

test("the spawn hook publishes each frame on fd 3 after the ack of the last on fd 4, runs every guarded effect after its one batch of checks, and completes the start", async (t) => {
  const w = world(t);
  const r = await runSpawnHook(w.env);
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(JSON.parse(r.out), { env: { AWEB_STANDING_CLIENT: join(w.root, "aweb"), AWEB_STANDING_IDENTITY_HOME: join(w.home, ".aweb-standing-seat") } });
  assert.deepEqual(r.frames.map((f) => f.seq), Array.from({ length: 21 }, (_, i) => i + 1));
  assert.equal(r.frames[0].receipt.binding.issuer.did_key, "did:key:z6MkM");
  const steps = r.frames.at(-1).receipt.steps;
  for (const step of ["create", "invite", "request", "receive", "approve", "import", "admit", "certificate", "connect", "wake"]) assert.equal(steps[step].state, "done", step);
  const calls = readFileSync(w.env.CLIENT_LOG, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(calls.map((a) => { const at = a.findIndex((x) => ["id", "team", "wake"].includes(x)); return a.slice(at, at + 3).join(" "); }), ["id team show-server", "id seat-binding preflight", "id seat-binding preflight", "id create --local", "id child invite", "id parent request", "id child receive", "id child approve", "id parent import", "id team add-member", "id team fetch-cert", "team connect --team", "wake register --registration-json"]);
});

test("on Claude the start ends at the connect: its launch loads the capability's channel plugin, and no wake is registered", async (t) => {
  const w = world(t);
  const r = await runSpawnHook({ ...w.env, OATS_HARNESS: "claude" });
  assert.equal(r.code, 0, r.err);
  const { env, launch } = JSON.parse(r.out);
  assert.deepEqual(env, { AWEB_STANDING_CLIENT: join(w.root, "aweb"), AWEB_STANDING_IDENTITY_HOME: join(w.home, ".aweb-standing-seat"), AWEB_DELIVERY: "channel" });
  const plugin = fileURLToPath(new URL("../oats-package/capabilities/aweb-messaging/plugin", import.meta.url));
  assert.deepEqual(launch, { claude: `${claudeOptions(env.AWEB_STANDING_CLIENT, w.home)} --plugin-dir '${plugin}' --dangerously-load-development-channels ${STANDING_PLUGIN}` });
  assert.equal(statSync(join(w.home, MESSAGES)).mode & 0o777, 0o700);
  // What that directory loads: the plugin of that name, whose server file is there.
  assert.equal(`plugin:${JSON.parse(readFileSync(join(plugin, ".claude-plugin", "plugin.json"), "utf8")).name}@inline`, STANDING_PLUGIN);
  const [file] = JSON.parse(readFileSync(join(plugin, ".mcp.json"), "utf8")).mcpServers["aweb-channel-standing"].args;
  assert.ok(existsSync(file.replace("${CLAUDE_PLUGIN_ROOT}", plugin)), file);
  // And its prompt hook, which marks a mail read once Claude takes it.
  const [{ hooks: [hook] }] = JSON.parse(readFileSync(join(plugin, "hooks", "hooks.json"), "utf8")).hooks.UserPromptSubmit;
  assert.ok(existsSync(/"(.*)"/.exec(hook.command)[1].replace("${CLAUDE_PLUGIN_ROOT}", plugin)), hook.command);
  const { binding, steps } = r.frames.at(-1).receipt;
  assert.deepEqual([binding.team.delivery.mode, binding.team.delivery.runtime_owner], ["native-channel", "native-channel"]);
  assert.deepEqual([steps.connect.state, steps.wake.state], ["done", "unstarted"]);
  assert.doesNotMatch(readFileSync(w.env.CLIENT_LOG, "utf8"), /"wake"/);
});

test("on Claude behind the stream bridge the launch loads no channel: the bridge holds the seat's stream", async (t) => {
  const w = world(t);
  const bridge = fileURLToPath(new URL("../oats-package/capabilities/aweb-messaging/bin/claude-stream.mjs", import.meta.url));
  const r = await runSpawnHook({ ...w.env, OATS_HARNESS: "claude", OATS_HARNESS_EXECUTABLE: bridge });
  assert.equal(r.code, 0, r.err);
  const answer = JSON.parse(r.out);
  assert.deepEqual(answer, { env: { AWEB_STANDING_CLIENT: join(w.root, "aweb"), AWEB_STANDING_IDENTITY_HOME: join(w.home, ".aweb-standing-seat"), AWEB_DELIVERY: "stream" },
    launch: { claude: claudeOptions(join(w.root, "aweb"), w.home) } });
  // The seat is bound as on every Claude start, and no wake is registered: two would deliver each mail twice.
  const { binding, steps } = r.frames.at(-1).receipt;
  assert.deepEqual([binding.team.delivery.mode, binding.team.delivery.runtime_owner], ["native-channel", "native-channel"]);
  assert.deepEqual([steps.connect.state, steps.wake.state], ["done", "unstarted"]);
  assert.doesNotMatch(readFileSync(w.env.CLIENT_LOG, "utf8"), /"wake"/);
  // Any other executable is Claude itself, with its channel.
  const plain = await runSpawnHook({ ...world(t).env, OATS_HARNESS: "claude", OATS_HARNESS_EXECUTABLE: BIN });
  assert.equal(JSON.parse(plain.out).env.AWEB_DELIVERY, "channel");
});

test("on pi the start ends at the connect: its launch loads the capability's pi extension (@awebai/pi-standing), and no wake is registered", async (t) => {
  const w = world(t);
  const r = await runSpawnHook({ ...w.env, OATS_HARNESS: "pi" });
  assert.equal(r.code, 0, r.err);
  const { env, launch } = JSON.parse(r.out);
  const extension = fileURLToPath(new URL("../oats-package/capabilities/aweb-messaging/pi-extension/index.js", import.meta.url));
  // The launch names its copy: pi also loads any copy its own settings install, and only this one serves the seat.
  assert.deepEqual(env, { AWEB_STANDING_CLIENT: join(w.root, "aweb"), AWEB_STANDING_IDENTITY_HOME: join(w.home, ".aweb-standing-seat"), AWEB_STANDING_PI_EXTENSION: extension, AWEB_DELIVERY: "channel" });
  assert.deepEqual(launch, { pi: `--extension '${extension}'` });
  // What pi loads there: an extension, a default export pi calls with its API.
  assert.equal(typeof (await import(pathToFileURL(extension).href)).default, "function");
  const { binding, steps } = r.frames.at(-1).receipt;
  assert.deepEqual([binding.team.delivery.mode, binding.team.delivery.runtime_owner], ["native-pi", "native-pi"]);
  assert.deepEqual([steps.connect.state, steps.wake.state], ["done", "unstarted"]);
  assert.doesNotMatch(readFileSync(w.env.CLIENT_LOG, "utf8"), /"wake"/);
});

test("a harness with no extension of aweb's (Codex) is woken by the broker: its seat is registered and its launch loads nothing", async (t) => {
  const w = world(t);
  const r = await runSpawnHook({ ...w.env, OATS_HARNESS: "codex" });
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(JSON.parse(r.out), { env: { AWEB_STANDING_CLIENT: join(w.root, "aweb"), AWEB_STANDING_IDENTITY_HOME: join(w.home, ".aweb-standing-seat") } });
  const { binding, steps } = r.frames.at(-1).receipt;
  assert.deepEqual([binding.team.delivery.mode, binding.team.delivery.runtime_owner], ["session", "external-session"]);
  assert.equal(steps.wake.state, "done");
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
  assert.deepEqual(answer.result, { status: "ready", problems: [], warnings: [] });
});

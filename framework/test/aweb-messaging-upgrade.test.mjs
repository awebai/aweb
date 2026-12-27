import "../scripts/test-file-tmpdir.mjs";
// aweb.messaging's move through the kernel's `--members` upgrade (what `aweb refresh` applies): a home
// spawned by an older build (its aweb.messaging copy declares no upgrade hook, its client is the old
// one) moves to the running build's module and client. The launch's AWEB_STANDING_CLIENT and the
// settings' digest name the new client; the seat's identity files, its binding artifacts and its
// receipt are byte for byte the same; a retire runs the new client. A move that cannot be made safely
// keeps the module and the old client, and the rest applies; an undo goes back to the old client.
// Also the kernel's side for any module: a spawn hook's launch contribution survives a move and its
// undo, and an upgrade hook's `env` may set only the names its own contribution holds.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { v2Deployment, git } from "./helpers/v2-deployment.mjs";
import { briefingCore } from "./helpers/briefing-core.mjs";
import { contentDigest } from "../lib/remote.mjs";
import { writeLock } from "../lib/packages.mjs";
import { planUpgrade, applyUpgrade } from "../lib/instance-upgrade.mjs";
import { prepareLaunchHooks } from "../lib/core.mjs";
import { upgradeSeat } from "../oats-package/capabilities/aweb-messaging/lib/seat-upgrade.mjs";
import { initialReceipt } from "../oats-package/capabilities/aweb-messaging/lib/receipt.mjs";

const CAPABILITY_DIR = fileURLToPath(new URL("../oats-package/capabilities/aweb-messaging", import.meta.url));
const sha = (b) => createHash("sha256").update(b).digest("hex");
const json = (p) => JSON.parse(readFileSync(p, "utf8"));
const MESSAGING = "aweb.messaging";

// A stand-in client named NAME, in the host directory: it answers the seat start's reads, checks and
// guarded effects (as the kernel spawn test's does), writes the seat's identity files at create,
// answers `version` and `who`, and logs every call. `who` refuses the seat while <NAME>.unreadable
// exists, or after the number of answers that <NAME>.who-fails-after holds.
const CLIENT = (name) => `#!/usr/bin/env node
const { createHash } = require("node:crypto");
const { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } = require("node:fs");
const { join } = require("node:path");
const argv = process.argv.slice(2);
appendFileSync(join(__dirname, "calls.log"), JSON.stringify({ client: "${name}", argv }) + "\\n");
if (argv[0] === "version") { console.log(JSON.stringify({ version: "0.0.0-dev.${name}", commit: "" })); process.exit(0); }
if (argv.includes("who")) {
  const count = join(__dirname, "${name}.who-count"), after = join(__dirname, "${name}.who-fails-after");
  const n = existsSync(count) ? Number(readFileSync(count, "utf8")) : 0;
  writeFileSync(count, String(n + 1));
  if (existsSync(join(__dirname, "${name}.unreadable")) || (existsSync(after) && n >= Number(readFileSync(after, "utf8")))) {
    console.log(JSON.stringify({ error: { code: "not_standing", message: "identity home is not a standing home (mixed): it also holds seat-v9.json" } }));
    process.exit(1);
  }
  console.log(JSON.stringify({ id: "did:key:z6MkS", domain: "acme.com", identity_valid: true })); process.exit(0);
}
if (argv.includes("show-server")) { console.log(JSON.stringify({ status: "ok", team_id: "crew:acme.com", server_url: "https://app.acme.com/api", registry_url: "https://r.acme.com" })); process.exit(0); }
// A retire's workspace delete answers a confirmed release, as the real client does when it retired
// and revoked exactly the seat's member certificate (lib/seat-retire.mjs needs that answer).
if (argv.includes("workspace") && argv.includes("delete")) {
  const workspace = argv[argv.indexOf("delete") + 1], certificate = argv[argv.indexOf("--expect-certificate") + 1];
  console.log(JSON.stringify({ identity_deleted: true, alias_released: true, release: { effect: "retire_member", outcome: "confirmed", code: "retired_and_revoked", team_id: "crew:acme.com", subject: { did: "did:key:z6MkS" }, target: { workspace_id: workspace, certificate_id: certificate } } }));
  process.exit(0);
}
if (!argv.includes("--expected-binding-file")) process.exit(0);
const bytes = readFileSync(argv[argv.indexOf("--expected-binding-file") + 1]);
const f = JSON.parse(bytes);
if (f.mode === "resolve") { console.log(JSON.stringify({ surface: f.surface, mode: "resolve", binding: { ...f.expected, issuer: { ...f.expected.issuer, did_key: "did:key:z6MkM" } } })); process.exit(0); }
if (f.mode === "check") { console.log(JSON.stringify({ surface: f.surface, mode: "check", stage: f.stage, binding_id: f.binding.binding_id })); process.exit(0); }
const stamp = { binding_id: f.binding.binding_id, attempt_key: f.call.attempt_key, intent_sha256: createHash("sha256").update(bytes).digest("hex") };
const op = f.call.operation;
if (op === "create") {
  const seat = f.binding.seat_home;
  mkdirSync(seat, { recursive: true, mode: 0o700 });
  for (const [n, text] of [["standing-home.json", "{\\"type\\":\\"standing\\",\\"version\\":1}\\n"], ["identity.yaml", "did: did:key:z6MkS\\n"], ["signing.key", "seat key bytes\\n"], ["id-chain.json", "{\\"certificates\\":[]}\\n"]]) writeFileSync(join(seat, n), text, { mode: 0o600 });
  console.log(JSON.stringify({ surface: f.surface, mode: "effect", operation: "create", ...stamp, status: "created", seat: { did_key: "did:key:z6MkS" } }));
}
if (op === "invite") console.log(JSON.stringify({ invitation_id: "inv-1", ...stamp, status: "done" }));
if (op === "request") { writeFileSync(f.call.arguments.out, "{\\"request\\":1}\\n", { flag: "wx", mode: 0o600 }); console.log(JSON.stringify({ request_id: "req-1", ...stamp, status: "done" })); }
if (op === "receive" || op === "import") console.log(JSON.stringify({ ...stamp, status: "done" }));
if (op === "approve") process.stdout.write("{\\"response\\":1}\\n");
if (op === "admit") console.log(JSON.stringify({ surface: f.surface, mode: "effect", operation: "admit", ...stamp, status: "admitted", admission: { team_id: f.binding.team.id, registry_url: f.binding.team.registry_url, member_did_key: f.seat.did_key, certificate_id: "c-1", certificate_sha256: "c".repeat(64) }, registration: "current" }));
if (op === "fetch") console.log(JSON.stringify({ status: "installed", team_id: f.binding.team.id, alias: "seat", certificate_id: f.call.arguments.certificate_id, cert_path: "/seat/crew.pem", ...stamp }));
if (op === "connect") console.log(JSON.stringify({ status: "connected", team_id: f.call.arguments.team_id, alias: "seat", aweb_url: f.call.arguments.api_base, workspace_id: "ws-1", ...stamp }));
if (op === "wake") console.log(JSON.stringify({ status: "registered", home: f.binding.instance_home, identity_home: f.binding.seat_home, team_id: f.binding.team.id, delivery: f.binding.team.delivery.mode, runtime_delivery: f.binding.team.delivery.runtime_owner, ...stamp }));
`;

/** The host: both clients, the enrollment, the membership and a founder home, made before the deployment. */
function hostOf(t) {
  const host = realpathSync(mkdtempSync(join(tmpdir(), "aweb-host-")));
  t.after(() => rmSync(host, { recursive: true, force: true }));
  const file = (n, text, mode) => { const p = join(host, n); writeFileSync(p, text); if (mode) chmodSync(p, mode); return { path: p, sha256: sha(text) }; };
  const old = file("aweb-old", CLIENT("old"), 0o755);
  const next = file("aweb-new", CLIENT("new"), 0o755);
  const enr = file("enrollment.json", "{}\n"), mem = file("membership.json", "{}\n");
  const settings = {
    enrollment_identity_home: join(host, "m"), enrollment_id: "did:aw:m", enrollment_domain: "acme.com",
    enrollment_registry_url: "https://r.acme.com", enrollment_person: "did:aw:p", enrollment_result: enr.path, enrollment_result_sha256: enr.sha256,
    client_path: old.path, client_sha256: old.sha256, team_reader_home: join(host, "r"), team_founder_home: join(host, "f"),
    membership_handback: mem.path, membership_handback_sha256: mem.sha256,
  };
  const calls = () => existsSync(join(host, "calls.log")) ? readFileSync(join(host, "calls.log"), "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
  return { host, old, next, settings, calls };
}

/** The real aweb.messaging as package files; `upgradeHook: false` is a copy as builds before its upgrade hook shipped it. */
function messagingFiles({ upgradeHook, inject }) {
  const out = {};
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const abs = join(dir, entry.name);
      if (entry.isDirectory()) { walk(abs); continue; }
      const rel = relative(CAPABILITY_DIR, abs);
      let text = readFileSync(abs, "utf8");
      if (rel === "oats.json") {
        const manifest = JSON.parse(text);
        if (!upgradeHook) delete manifest.hooks.upgrade;
        text = JSON.stringify(manifest, null, 2) + "\n";
      }
      if (rel === "injects/aweb-messaging.md" && inject) text = `${text}\n${inject}\n`;
      out[`core-package/capabilities/aweb.messaging/${rel}`] = (statSync(abs).mode & 0o111) ? { text, mode: 0o755 } : text;
    }
  };
  walk(CAPABILITY_DIR);
  return out;
}

// The fixture core: the work briefing, and an upgrade hook that adopts as the real oats.core's does
// (it keeps no meta), so that an undo may move it back too.
const CORE = Object.fromEntries([
  ["core-package/capabilities/oats.core/oats.json", { json: { capability: "oats.core", ...briefingCore()["oats.core"].manifest, hooks: { upgrade: "upgrade.mjs" }, description: "Fixture core: the work briefing alone" } }],
  ["core-package/capabilities/oats.core/upgrade.mjs", `console.log(JSON.stringify(process.env.OATS_UPGRADE_PHASE === "plan" ? { adopt: true } : { meta: {} }));\n`],
  ...Object.entries(briefingCore()["oats.core"].files).map(([rel, text]) => ["core-package/capabilities/oats.core/" + rel, text]),
]);

/** A deployment whose package acme.core holds oats.core and aweb.messaging (as an older build shipped it),
 *  a soul `dev` with both and a member rule, and the host's settings naming the old client. */
function fixture(t) {
  const h = hostOf(t);
  const fx = v2Deployment({
    t,
    souls: { dev: { soul: { work: "directory", capabilities: { "oats.core": { from: "package" }, [MESSAGING]: { from: "package" }, "local.rules": { from: "here" } } }, agents: "# Dev v1\n" } },
    capabilities: { "local.rules": { manifest: { version: "1.0.0", inject: "inject.md" }, files: { "inject.md": "Rule v1." } } },
    workspace: { teams: { crew: { team: "crew:acme.com" } }, defaultTeam: "crew" },
    local: { settings: { [MESSAGING]: h.settings } },
  });
  const pkg = (version) => ({ "core-package/oats-package.json": { json: { package: "acme.core", version, capabilities: ["capabilities/oats.core", "capabilities/aweb.messaging"] } } });
  const c1 = fx.commit({
    "oats-workspace.yaml": { yaml: { schemaVersion: 2, name: "fixture", members: [fx.ref], teams: { crew: { team: "crew:acme.com" } }, defaultTeam: "crew", defaults: { knowledge: "none", messaging: "none", tasks: "none" }, packages: { "acme.core": `git:${fx.key}@main` } } },
    ...pkg("1.0.0"), ...CORE, ...messagingFiles({ upgradeHook: false }),
  });
  const lockAt = (commit) => writeLock(fx.dep, { lockfileVersion: 3, packages: { "acme.core": { source: `git:${fx.key}@main`, url: fx.ref, path: "core-package", version: `1.0.0+${commit.slice(0, 12)}`, commit, integrity: contentDigest(join(fx.member, "core-package")), capabilities: ["oats.core", MESSAGING] } } });
  lockAt(c1);
  /** The running build: aweb.messaging with its upgrade hook, a new rule and a new soul body, locked. */
  const nextBuild = () => {
    const c = fx.commit({ ...messagingFiles({ upgradeHook: true, inject: "Messaging v2." }), "capabilities/local.rules/inject.md": "Rule v2.", "souls/dev/AGENTS.md": "# Dev v2\n" });
    lockAt(c);
    return c;
  };
  return { fx, h, c1, nextBuild };
}

/** Every file of `dir` → its sha256, for a byte-for-byte comparison. */
function bytesOf(dir) {
  const out = {};
  const walk = (d) => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) walk(p); else out[relative(dir, p)] = sha(readFileSync(p)); } };
  walk(dir);
  return out;
}

// Codex: a harness that loads no channel of aweb's, so its seat has a wake registration to keep and to end.
async function spawnSeat(fx, harness = "codex") {
  const { home } = await fx.spawn("dev", { name: "seat", harness, noLaunch: true });
  const real = realpathSync(home);
  return { home: real, seat: join(real, ".aweb-standing-seat"), artifacts: join(real, ".aweb-seat-binding-v1") };
}

const launchEnv = (home) => json(join(home, "instance.json")).launch.hooks.env;
const recordedSettings = (home) => {
  const meta = json(join(home, "instance.json"));
  return {
    providers: meta.providers[MESSAGING],
    capabilities: meta.capabilities.find((c) => c.id === MESSAGING).settings,
    runtime: meta.capabilityRuntime.find((c) => c.id === MESSAGING).settings,
    contribution: meta.launch.hooks.contributions.find((c) => c.capability === MESSAGING).settings,
  };
};
const clientOf = (settings) => ({ client_path: settings.client_path, client_sha256: settings.client_sha256 });

test("a refresh moves an older build's agent to the running build's client: its launch and settings name it, its identity is byte for byte the same, and a retire runs it", async (t) => {
  const { fx, h, nextBuild } = fixture(t);
  const { home, seat, artifacts } = await spawnSeat(fx);
  const spawnCalls = h.calls().length;
  assert.ok(spawnCalls > 0 && h.calls().every((c) => c.client === "old"), "the spawn ran the old client only");
  assert.equal(launchEnv(home).AWEB_STANDING_CLIENT, h.old.path);
  const seatBefore = bytesOf(seat), artifactsBefore = bytesOf(artifacts);
  const metaBefore = JSON.stringify(json(join(home, "instance.json")).capabilityMeta[MESSAGING]);
  const identityHomeBefore = launchEnv(home).AWEB_STANDING_IDENTITY_HOME;
  assert.equal(identityHomeBefore, seat);

  nextBuild();
  const runningClient = { client_path: h.next.path, client_sha256: h.next.sha256 };
  const plan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, runningClient }));
  const row = plan.modules.find((m) => m.capability === MESSAGING);
  assert.ok(row, "aweb.messaging moves, as every other module");
  assert.equal(row.provider.decision, "adopt");
  assert.deepEqual(row.settings, { client_path: { from: h.old.path, to: h.next.path }, client_sha256: { from: h.old.sha256, to: h.next.sha256 } });
  assert.equal(plan.kept.some((k) => k.capability === MESSAGING), false);
  assert.ok(plan.modules.some((m) => m.capability === "local.rules"), "the rest moves too");

  const receipt = await fx.inEnv(() => applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, runningClient, planRevision: plan.planRevision, idempotencyKey: "move-client" }));
  assert.equal(receipt.status, "complete");

  // Where the launch reads the client, and every record of its digest: the new client.
  assert.equal(launchEnv(home).AWEB_STANDING_CLIENT, h.next.path);
  assert.equal(launchEnv(home).AWEB_STANDING_IDENTITY_HOME, identityHomeBefore, "the identity home stays");
  for (const [where, s] of Object.entries(recordedSettings(home))) assert.deepEqual(clientOf(s), runningClient, `${where} names the new client`);
  const meta = json(join(home, "instance.json"));
  const prepared = await fx.inEnv(() => prepareLaunchHooks({ frozen: meta.launch, harness: meta.launch.harness, resolvedCfg: null, home, meta, contextDir: meta.repo, pass: "none" }));
  assert.equal(prepared.env.AWEB_STANDING_CLIENT, h.next.path, "a start launches the agent with the new client");
  assert.match(readFileSync(join(home, "AGENTS.md"), "utf8"), /Messaging v2\./, "the module's own text moved with it");

  // Nothing of the identity is rewritten: the seat, its binding artifacts and its receipt.
  assert.deepEqual(bytesOf(seat), seatBefore, "the seat's identity files are byte for byte the same");
  assert.deepEqual(bytesOf(artifacts), artifactsBefore, "the binding artifacts and the wake registration are the same");
  assert.equal(JSON.stringify(meta.capabilityMeta[MESSAGING]), metaBefore, "the seat receipt, its binding included, is the same");

  // The move only read the seat, and only with the new client.
  const moveCalls = h.calls().slice(spawnCalls);
  assert.ok(moveCalls.length > 0 && moveCalls.every((c) => c.client === "new"));
  assert.deepEqual([...new Set(moveCalls.map((c) => c.argv.join(" ")))].sort(), [`--identity-home ${seat} who --json`, "version --json"].sort());

  // A retire from the refreshed home runs the new client: the wake registration and the membership end.
  const r = fx.cli(["retire", "seat", "--json"]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const retireCalls = h.calls().slice(spawnCalls + moveCalls.length);
  assert.ok(retireCalls.length > 0 && retireCalls.every((c) => c.client === "new"), "the retire ran the new client");
  assert.ok(retireCalls.some((c) => c.argv.slice(0, 2).join(" ") === "wake deregister"));
  // A connected seat's membership ends with its workspace: one delete retires and revokes it
  // (lib/seat-retire.mjs).
  assert.ok(retireCalls.some((c) => c.argv.includes("workspace") && c.argv.includes("delete") && c.argv.includes("--retire-member")));
  assert.equal(existsSync(home), false, "the retire finished");
});

// Claude's list of the commands that run without a question names the client by its path (lib/unasked.mjs), and each
// start tells Claude the client of now: with the list of the client before, every mail command would wait for a person.
test("after a move the next start of Claude allows the commands of the new client, and only one that moved is answered anew", async (t) => {
  const { fx, h, nextBuild } = fixture(t);
  const { home } = await spawnSeat(fx, "claude");
  const start = async (pass) => {
    const meta = json(join(home, "instance.json"));
    return fx.inEnv(() => prepareLaunchHooks({ frozen: meta.launch, harness: "claude", resolvedCfg: null, home, meta, contextDir: meta.repo, pass }));
  };
  const recorded = () => json(join(home, "instance.json")).launch.hooks;
  const before = recorded().launch.claude, moved = before.replaceAll(h.old.path, h.next.path);
  assert.ok(before.includes(`'Bash(${h.old.path} mail reply *)'`), before);
  assert.deepEqual((await start("real")).refreshed, [], "nothing moved: the hook answers that all stays");

  nextBuild();
  const runningClient = { client_path: h.next.path, client_sha256: h.next.sha256 };
  const options = { remoteOptions: fx.remoteOptions, members: true, runningClient };
  const plan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", options));
  await fx.inEnv(() => applyUpgrade(fx.dep, fx.root, "seat", { ...options, planRevision: plan.planRevision, idempotencyKey: "move-claude" }));

  const [planned, real] = [await start("preview"), await start("real")];
  assert.deepEqual([real.launch, real.env, real.contributions], [planned.launch, planned.env, planned.contributions], "a preview says what the start does");
  assert.equal(real.env.AWEB_STANDING_CLIENT, h.next.path);
  assert.equal(real.launch.claude, moved, "the same options, each with the new client");
  assert.deepEqual(real.env, recorded().env, "the client, the identity home and the delivery stay as the move left them");
});

test("a move that cannot be made safely keeps aweb.messaging and the old client, names why, and the rest applies", async (t) => {
  const cases = {
    "the new client cannot read the seat": (h) => { writeFileSync(join(h.host, "new.unreadable"), ""); return { client_path: h.next.path, client_sha256: h.next.sha256 }; },
    "the new client is not the bytes its digest pins": (h) => ({ client_path: h.next.path, client_sha256: "0".repeat(64) }),
    "the running build has no client": () => ({ missing: "/opt/build/aweb: ENOENT" }),
  };
  for (const [name, runningClientOf] of Object.entries(cases)) {
    await t.test(name, async (t) => {
      const { fx, h, nextBuild } = fixture(t);
      const { home, seat } = await spawnSeat(fx);
      const seatBefore = bytesOf(seat);
      nextBuild();
      const runningClient = runningClientOf(h);
      const plan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, runningClient }));
      assert.equal(plan.modules.some((m) => m.capability === MESSAGING), false, "aweb.messaging does not move");
      const kept = plan.kept.find((k) => k.capability === MESSAGING);
      assert.ok(kept?.needsRespawn, "it is kept and named");
      assert.match(kept.reason, /^kept at 1\.0\.0\+[0-9a-f]{12} @ [0-9a-f]{12}: /);
      assert.match(kept.reason, name === "the running build has no client" ? /no client to move the agent to/ : name.includes("digest") ? /not the client whose digest the settings pin/ : /cannot read the seat/);
      await fx.inEnv(() => applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, runningClient, planRevision: plan.planRevision, idempotencyKey: "keep-client" }));
      // The rest applied; the agent keeps its module and its client, and the records agree.
      const agents = readFileSync(join(home, "AGENTS.md"), "utf8");
      assert.match(agents, /Rule v2\./);
      assert.doesNotMatch(agents, /Messaging v2\./);
      assert.equal(launchEnv(home).AWEB_STANDING_CLIENT, h.old.path);
      for (const s of Object.values(recordedSettings(home))) assert.deepEqual(clientOf(s), { client_path: h.old.path, client_sha256: h.old.sha256 });
      assert.deepEqual(bytesOf(seat), seatBefore);
    });
  }
});

test("a check that fails in the apply rolls the move back whole; planned again, aweb.messaging is kept and the rest applies", async (t) => {
  const { fx, h, nextBuild } = fixture(t);
  const { home } = await spawnSeat(fx);
  nextBuild();
  // The seat reads for the plan and for the apply's own plan, and no more: the apply's check fails.
  writeFileSync(join(h.host, "new.who-fails-after"), "2");
  const runningClient = { client_path: h.next.path, client_sha256: h.next.sha256 };
  const plan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, runningClient }));
  assert.ok(plan.modules.some((m) => m.capability === MESSAGING && m.provider.decision === "adopt"));
  const agentsBefore = readFileSync(join(home, "AGENTS.md"), "utf8");
  await assert.rejects(
    fx.inEnv(() => applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, runningClient, planRevision: plan.planRevision, idempotencyKey: "apply-fails" })),
    (e) => e.code === "E_UPGRADE_REFUSED" && e.details?.capability === MESSAGING && e.details?.phase === "apply" && e.details?.rolledBack === true && /cannot read the seat/.test(e.message),
  );
  // Never a half move: the home is as it was, and it starts with the old client.
  assert.equal(readFileSync(join(home, "AGENTS.md"), "utf8"), agentsBefore);
  assert.equal(launchEnv(home).AWEB_STANDING_CLIENT, h.old.path);
  for (const s of Object.values(recordedSettings(home))) assert.equal(s.client_path, h.old.path);

  const again = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, runningClient }));
  assert.match(again.kept.find((k) => k.capability === MESSAGING)?.reason ?? "", /cannot read the seat/);
  await fx.inEnv(() => applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, members: true, runningClient, planRevision: again.planRevision, idempotencyKey: "apply-rest" }));
  assert.match(readFileSync(join(home, "AGENTS.md"), "utf8"), /Rule v2\./);
  assert.equal(launchEnv(home).AWEB_STANDING_CLIENT, h.old.path);
});

/** A home moved to the new client: the fixture, the seat, and the state before the move. */
async function movedSeat(t) {
  const f = fixture(t);
  const seat = await spawnSeat(f.fx);
  const before = { settings: recordedSettings(seat.home), seat: bytesOf(seat.seat) };
  f.nextBuild();
  const runningClient = { client_path: f.h.next.path, client_sha256: f.h.next.sha256 };
  const plan = await f.fx.inEnv(() => planUpgrade(f.fx.dep, f.fx.root, "seat", { remoteOptions: f.fx.remoteOptions, members: true, runningClient }));
  await f.fx.inEnv(() => applyUpgrade(f.fx.dep, f.fx.root, "seat", { remoteOptions: f.fx.remoteOptions, members: true, runningClient, planRevision: plan.planRevision, idempotencyKey: "move" }));
  assert.equal(launchEnv(seat.home).AWEB_STANDING_CLIENT, f.h.next.path);
  return { ...f, ...seat, before };
}
/** What an undo moves back together: the settings, the launch environment, the module's copy, and the rules. */
const undoState = (home) => ({
  settings: recordedSettings(home),
  env: launchEnv(home),
  copy: bytesOf(join(home, ".oats/modules", MESSAGING)),
  agents: readFileSync(join(home, "AGENTS.md"), "utf8"),
});
const undoPlan = (m) => m.fx.inEnv(() => planUpgrade(m.fx.dep, m.fx.root, "seat", { remoteOptions: m.fx.remoteOptions, undo: true }));
const undoApply = (m, plan, key) => m.fx.inEnv(() => applyUpgrade(m.fx.dep, m.fx.root, "seat", { remoteOptions: m.fx.remoteOptions, undo: true, planRevision: plan.planRevision, idempotencyKey: key }));

test("an undo that cannot go back to the old client refuses whole: the settings, the launch environment and the module's copy stay as the move left them", async (t) => {
  const cases = {
    "the old client is gone": {
      breakIt: (h) => renameSync(h.old.path, `${h.old.path}.away`),
      reason: /the client .* is missing/,
    },
    "the old client is not the bytes its digest pins": {
      breakIt: (h) => writeFileSync(h.old.path, `${CLIENT("old")}// other bytes\n`, { mode: 0o755 }),
      reason: /is not the client whose digest the settings pin/,
    },
    "the hook refuses: the old client cannot read the seat": {
      breakIt: (h) => writeFileSync(join(h.host, "old.unreadable"), ""),
      reason: /cannot read the seat/,
    },
  };
  for (const [name, { breakIt, reason }] of Object.entries(cases)) {
    await t.test(name, async (t) => {
      const m = await movedSeat(t);
      const moved = undoState(m.home);
      breakIt(m.h);
      const plan = await undoPlan(m);
      const row = plan.modules.find((r) => r.capability === MESSAGING);
      assert.equal(row.provider.decision, "refuse");
      assert.match(row.provider.reason, reason);
      await assert.rejects(undoApply(m, plan, "undo-refused"), (e) => e.code === "E_UPGRADE_REFUSED" && reason.test(e.message));
      assert.deepEqual(undoState(m.home), moved, "nothing moved back");
      assert.deepEqual(bytesOf(m.seat), m.before.seat);
    });
  }
  await t.test("the hook refuses in the apply", async (t) => {
    const m = await movedSeat(t);
    const moved = undoState(m.home);
    // The seat reads for the plan and for the apply's own plan, and no more.
    const count = join(m.h.host, "old.who-count");
    const n = existsSync(count) ? Number(readFileSync(count, "utf8")) : 0;
    writeFileSync(join(m.h.host, "old.who-fails-after"), String(n + 2));
    const plan = await undoPlan(m);
    assert.equal(plan.modules.find((r) => r.capability === MESSAGING).provider.decision, "adopt");
    await assert.rejects(undoApply(m, plan, "undo-apply-fails"), (e) => e.code === "E_UPGRADE_REFUSED" && e.details?.capability === MESSAGING && e.details?.phase === "apply" && e.details?.rolledBack === true);
    assert.deepEqual(undoState(m.home), moved, "nothing moved back");
  });
});

test("an undo of the move goes back to the old client: the copy it leaves answers, the settings, the launch environment and the copy move back together, and the seat runs the old client", async (t) => {
  const m = await movedSeat(t);
  const plan = await undoPlan(m);
  const row = plan.modules.find((r) => r.capability === MESSAGING);
  assert.equal(row.provider.decision, "adopt");
  assert.deepEqual(row.settings.client_path, { from: m.h.next.path, to: m.h.old.path });
  const calls = m.h.calls().length;
  await undoApply(m, plan, "undo");
  const back = undoState(m.home);
  assert.equal(back.env.AWEB_STANDING_CLIENT, m.h.old.path);
  assert.deepEqual(back.settings, m.before.settings, "every record of the client is the old one again");
  assert.equal(json(join(m.home, ".oats/modules", MESSAGING, "oats.json")).hooks.upgrade, undefined, "the old copy is back");
  assert.doesNotMatch(back.agents, /Messaging v2\./);
  const undoCalls = m.h.calls().slice(calls);
  assert.ok(undoCalls.length > 0 && undoCalls.every((c) => c.client === "old"), "the undo checked the old client");
  assert.ok(undoCalls.some((c) => c.argv.join(" ") === `--identity-home ${m.seat} who --json`), "the old client read the seat");
  assert.deepEqual(bytesOf(m.seat), m.before.seat);
  // The seat's commands after the undo run the old client: a retire's.
  const r = m.fx.cli(["retire", "seat", "--json"]);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const retireCalls = m.h.calls().slice(calls + undoCalls.length);
  assert.ok(retireCalls.length > 0 && retireCalls.every((c) => c.client === "old"), "the retire ran the old client");
});

test("the upgrade hook adopts only a seat this home holds, with a client that runs, and its apply sets the launch's client alone", (t) => {
  const h = hostOf(t);
  const home = join(h.host, "dev-1");
  const seat = join(home, ".aweb-standing-seat");
  mkdirSync(seat, { recursive: true });
  const receipt = initialReceipt({ binding_id: "b-1", instance_home: home, seat_home: seat, client: { path: h.old.path } });
  const settings = { ...h.settings, client_path: h.next.path, client_sha256: h.next.sha256 };
  const origins = Object.fromEntries(Object.keys(settings).map((k) => [`/${k}`, { kind: "host", at: "oats-local.yaml" }]));
  const env = (phase, over = {}) => ({ OATS_UPGRADE_PHASE: phase, OATS_INSTANCE_HOME: home, OATS_META: JSON.stringify(receipt), OATS_SETTINGS: JSON.stringify(settings), OATS_SETTINGS_ORIGINS: JSON.stringify(origins), ...over });
  const ran = [];
  const run = (answers) => (argv) => { ran.push(argv); return answers(argv); };
  const runs = run((argv) => argv[1] === "version" ? { status: 0, json: { version: "1.2.3" } } : { status: 0, json: { id: "did:key:z6MkS" } });

  assert.deepEqual(upgradeSeat(env("plan"), runs), { status: 0, answer: { adopt: true } });
  assert.deepEqual(ran, [[h.next.path, "version", "--json"], [h.next.path, "--identity-home", seat, "who", "--json"]], "it reads, with the client it moves to");
  assert.deepEqual(upgradeSeat(env("apply"), runs), { status: 0, answer: { meta: receipt, env: { AWEB_STANDING_CLIENT: h.next.path } } }, "the receipt as it is, and the client");

  const refused = (e, r = runs) => { const a = upgradeSeat(e, r); assert.equal(a.answer.adopt, false); assert.match(a.answer.remedy, /keeps its client/); return a.answer.reason; };
  assert.match(refused(env("plan", { OATS_META: "{}" })), /^aweb\.messaging: the home holds no seat receipt/);
  assert.match(refused(env("plan", { OATS_META: JSON.stringify({ ...receipt, binding: { ...receipt.binding, instance_home: "/elsewhere" } }) })), /the seat was bound at \/elsewhere/);
  assert.match(refused(env("plan", { OATS_SETTINGS_ORIGINS: "{}" })), /seat_settings_not_host/);
  assert.match(refused(env("plan"), run(() => ({ status: 127, json: null }))), /does not run \(version exited 127\)/);
  // The apply refuses with the reason as its warning, and exit 1: the kernel rolls the move back.
  const apply = upgradeSeat(env("apply"), run((argv) => argv[1] === "version" ? { status: 0, json: { version: "1.2.3" } } : { status: 1, json: { error: { message: "not a standing home" } } }));
  assert.equal(apply.status, 1);
  assert.match(apply.answer.warning, /the client 1\.2\.3 cannot read the seat .*: not a standing home/);
  assert.equal(upgradeSeat(env("undo"), runs).status, 1);
  // The direction: an undo is handled, and said so; a direction it does not know is refused.
  assert.deepEqual(upgradeSeat(env("plan", { OATS_UPGRADE_DIRECTION: "undo" }), runs), { status: 0, answer: { adopt: true, undo: true } });
  assert.deepEqual(upgradeSeat(env("apply", { OATS_UPGRADE_DIRECTION: "undo" }), runs), { status: 0, answer: { meta: receipt, env: { AWEB_STANDING_CLIENT: h.next.path }, undo: true } });
  assert.deepEqual(upgradeSeat(env("plan", { OATS_UPGRADE_DIRECTION: "forward" }), runs), { status: 0, answer: { adopt: true } });
  assert.match(refused(env("plan", { OATS_UPGRADE_DIRECTION: "sideways" })), /direction "sideways" is neither forward nor undo/);
});

test("a refresh also moves the kernel and the Node that say for an agent that it cannot hear, where its start recorded them; an undo leaves them to the kernel", (t) => {
  const h = hostOf(t);
  const home = join(h.host, "dev-1"), seat = join(home, ".aweb-standing-seat");
  mkdirSync(seat, { recursive: true });
  const receipt = initialReceipt({ binding_id: "b-1", instance_home: home, seat_home: seat, client: { path: h.old.path } });
  const settings = { ...h.settings, client_path: h.next.path, client_sha256: h.next.sha256 };
  const origins = Object.fromEntries(Object.keys(settings).map((k) => [`/${k}`, { kind: "host", at: "oats-local.yaml" }]));
  const runs = (argv) => argv[1] === "version" ? { status: 0, json: { version: "1.2.3" } } : { status: 0, json: { id: "did:key:z6MkS" } };
  const moved = (names, over = {}) => {
    writeFileSync(join(home, "instance.json"), JSON.stringify({ launch: { hooks: { contributions: [{ capability: "acme.env", env: ["AWEB_STANDING_NODE"] }, { capability: MESSAGING, env: names }] } } }));
    return upgradeSeat({ OATS_UPGRADE_PHASE: "apply", OATS_INSTANCE_HOME: home, OATS_META: JSON.stringify(receipt), OATS_SETTINGS: JSON.stringify(settings), OATS_SETTINGS_ORIGINS: JSON.stringify(origins), OATS_CLI_BIN: "/new/oats.mjs", OATS_NODE_BIN: "/new/node", ...over }, runs).answer.env;
  };
  const client = { AWEB_STANDING_CLIENT: h.next.path };
  assert.deepEqual(moved(["AWEB_STANDING_CLIENT", "AWEB_STANDING_KERNEL", "AWEB_STANDING_NODE"]), { ...client, AWEB_STANDING_KERNEL: "/new/oats.mjs", AWEB_STANDING_NODE: "/new/node" });
  assert.deepEqual(moved(["AWEB_STANDING_CLIENT"]), client, "a start before these names: the kernel takes no new one");
  assert.deepEqual(moved(["AWEB_STANDING_CLIENT", "AWEB_STANDING_KERNEL", "AWEB_STANDING_NODE"], { OATS_UPGRADE_DIRECTION: "undo" }), client);
});

// ---- the kernel's side, for any module ---------------------------------------------------------

/** A package module acme.env whose spawn hook contributes ACME_TOOL to the launch (and records meta),
 *  as aweb.messaging does; `upgrade` is its upgrade hook's source, or null for none. */
function envModule(upgrade) {
  return {
    "core-package/oats-package.json": { json: { package: "acme.core", version: "1.0.0", capabilities: ["capabilities/oats.core", "capabilities/acme.env"] } },
    "core-package/capabilities/acme.env/oats.json": { json: { capability: "acme.env", description: "Fixture: a spawn hook's launch environment", environment: ["ACME_TOOL"], hooks: { spawn: "spawn.mjs", ...(upgrade ? { upgrade: "upgrade.mjs" } : {}) } } },
    "core-package/capabilities/acme.env/spawn.mjs": `console.log(JSON.stringify({ env: { ACME_TOOL: "/v1/tool" }, meta: { tool: 1 } }));\n`,
    "core-package/capabilities/acme.env/upgrade.mjs": upgrade ?? null,
  };
}
/** An upgrade hook's source: it answers `env` in its apply when given, says it handles an undo when
 *  `handlesUndo`, and appends what it is told (phase, direction, target) to `log` when given. */
const UPGRADE = (env, { handlesUndo = true, log = null } = {}) => `import { appendFileSync } from "node:fs";
const phase = process.env.OATS_UPGRADE_PHASE, direction = process.env.OATS_UPGRADE_DIRECTION;
${log ? `appendFileSync(${JSON.stringify(log)}, JSON.stringify({ phase, direction, to: JSON.parse(process.env.OATS_UPGRADE_TO) }) + "\\n");` : ""}
const undo = ${handlesUndo} && direction === "undo" ? { undo: true } : {};
if (phase === "plan") console.log(JSON.stringify({ adopt: true, ...undo }));
else console.log(JSON.stringify({ meta: JSON.parse(process.env.OATS_META), ${env ? `env: ${JSON.stringify(env)}, ` : ""}...undo }));
`;

function envFixture(t) {
  const fx = v2Deployment({ t, souls: { dev: { soul: { work: "directory", capabilities: { "oats.core": { from: "package" }, "acme.env": { from: "package" } } } } } });
  const lockAt = (commit) => writeLock(fx.dep, { lockfileVersion: 3, packages: { "acme.core": { source: `git:${fx.key}@main`, url: fx.ref, path: "core-package", version: "1.0.0", commit, integrity: contentDigest(join(fx.member, "core-package")), capabilities: ["oats.core", "acme.env"] } } });
  const commit = (files) => { const c = fx.commit(files); lockAt(c); return c; };
  const c1 = commit({ "oats-workspace.yaml": { yaml: { schemaVersion: 2, name: "fixture", members: [fx.ref], defaults: { knowledge: "none", messaging: "none", tasks: "none" }, packages: { "acme.core": `git:${fx.key}@main` } } }, ...CORE, ...envModule(null) });
  return { fx, commit, c1 };
}
const upgradeOnce = async (fx, key, opts = {}) => {
  const plan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, ...opts }));
  return fx.inEnv(() => applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, ...opts, planRevision: plan.planRevision, idempotencyKey: key }));
};

test("a moving module with no launch hook keeps the launch environment its spawn hook contributed, on the move and on its undo; its hook is told the direction", async (t) => {
  const { fx, commit, c1 } = envFixture(t);
  const { home } = await fx.spawn("dev", { name: "seat", noLaunch: true });
  assert.equal(launchEnv(home).ACME_TOOL, "/v1/tool");
  const contribution = () => json(join(home, "instance.json")).launch.hooks.contributions.find((c) => c.capability === "acme.env");
  assert.deepEqual(contribution().env, ["ACME_TOOL"]);
  const logDir = realpathSync(mkdtempSync(join(tmpdir(), "acme-hook-")));
  t.after(() => rmSync(logDir, { recursive: true, force: true }));
  const log = join(logDir, "calls.log");
  const told = () => readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l));

  commit(envModule(UPGRADE(null, { log })));
  await upgradeOnce(fx, "move");
  assert.equal(launchEnv(home).ACME_TOOL, "/v1/tool", "an apply that answers no env leaves the spawn's value");
  assert.deepEqual(contribution().env, ["ACME_TOOL"]);
  assert.ok(told().length > 0 && told().every((c) => c.direction === "forward"), "a move forward says so");

  const before = told().length;
  await upgradeOnce(fx, "undo", { undo: true });
  assert.equal(launchEnv(home).ACME_TOOL, "/v1/tool", "the undo keeps it too");
  assert.deepEqual(contribution().env, ["ACME_TOOL"]);
  assert.equal(json(join(home, ".oats/modules/acme.env/oats.json")).hooks.upgrade, undefined, "the undo went back to the copy with no upgrade hook");
  // The hook of the copy the undo left answered both phases, told that it is an undo and what it goes back to.
  const undone = told().slice(before);
  assert.deepEqual(undone.map((c) => c.direction), undone.map(() => "undo"));
  assert.ok(undone.some((c) => c.phase === "plan") && undone.some((c) => c.phase === "apply"));
  assert.ok(undone.every((c) => c.to.commit === c1), "OATS_UPGRADE_TO names the copy the undo goes back to");
});

test("on an undo to a copy with no upgrade hook, a hook of the copy it leaves that does not handle an undo refuses it, and the undo refuses whole", async (t) => {
  const { fx, commit } = envFixture(t);
  const { home } = await fx.spawn("dev", { name: "seat", noLaunch: true });
  commit(envModule(UPGRADE({ ACME_TOOL: "/v2/tool" }, { handlesUndo: false })));
  await upgradeOnce(fx, "move");
  const state = () => ({ env: launchEnv(home), copy: bytesOf(join(home, ".oats/modules/acme.env")), meta: json(join(home, "instance.json")).capabilityMeta["acme.env"] });
  const moved = state();
  assert.equal(moved.env.ACME_TOOL, "/v2/tool");

  const plan = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, undo: true }));
  const row = plan.modules.find((m) => m.capability === "acme.env");
  assert.equal(row.provider.decision, "refuse");
  assert.match(row.provider.reason, /does not handle an undo/);
  await assert.rejects(
    fx.inEnv(() => applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, undo: true, planRevision: plan.planRevision, idempotencyKey: "undo" })),
    (e) => e.code === "E_UPGRADE_REFUSED" && /acme\.env.*does not handle an undo/.test(e.message),
  );
  assert.deepEqual(state(), moved, "nothing moved back");
});

test("an upgrade hook's env sets the names its module's own contribution holds; any other answer is refused with the module and the name, and the home is as before", async (t) => {
  const { fx, commit } = envFixture(t);
  const { home } = await fx.spawn("dev", { name: "seat", noLaunch: true });
  commit(envModule(UPGRADE({ ACME_TOOL: "/v2/tool" })));
  await upgradeOnce(fx, "set");
  assert.equal(launchEnv(home).ACME_TOOL, "/v2/tool");

  // The whole home as the refused move found it: its record, its module's copy, its rules, the
  // previous state an undo needs, and no new upgrade journal (a partial receipt, which a start
  // refuses) or staging left behind.
  const state = () => ({
    record: readFileSync(join(home, "instance.json"), "utf8"),
    copy: bytesOf(join(home, ".oats/modules/acme.env")),
    agents: readFileSync(join(home, "AGENTS.md"), "utf8"),
    previous: bytesOf(join(home, ".oats/previous")),
    oats: readdirSync(join(home, ".oats")).sort(),
  });
  const before = state();
  const refusals = [
    ["a name its contribution does not hold", { ACME_TOOL: "/v3/tool", PATH: "/evil" }, /acme\.env upgrade hook answered env PATH, which its recorded launch contribution does not hold/],
    ["a value that is not a string", { ACME_TOOL: 3 }, /acme\.env upgrade hook answered an env that is not an object of strings/],
  ];
  for (const [i, [why, env, message]] of refusals.entries())
    await t.test(why, async () => {
      commit(envModule(UPGRADE(env)));
      // The hook exited 0, and its answer is refused: that is the hook's refusal, so nothing of the
      // answer is taken and the move rolls back whole (no hook succeeded before it).
      await assert.rejects(upgradeOnce(fx, `refused-${i}`), (e) => e.code === "E_UPGRADE_REFUSED" && e.details?.rolledBack === true && e.details?.phase === "apply" && message.test(e.message));
      assert.deepEqual(state(), before, "the home is as before: no half move");
      assert.equal(launchEnv(home).ACME_TOOL, "/v2/tool");
    });

  // Nothing is left to finish: a good move goes through at once.
  commit(envModule(UPGRADE({ ACME_TOOL: "/v4/tool" })));
  await upgradeOnce(fx, "after");
  assert.equal(launchEnv(home).ACME_TOOL, "/v4/tool");
});

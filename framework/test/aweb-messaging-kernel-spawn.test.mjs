import "../scripts/test-file-tmpdir.mjs";
// aweb.messaging through the kernel's own spawn: the shipped capability directory, host settings in
// oats-local.yaml, the soul's default team mapped, and a stand-in client that answers the reads, the
// checks and every guarded effect. The spawn runs create, issuance, admission, activation, connect and,
// for a harness that loads no channel of aweb's, the wake registration, with their checks, and
// succeeds: the home holds the seat's whole start. A pi agent's launch loads aweb's pi extension instead.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { v2Deployment } from "./helpers/v2-deployment.mjs";

const CAPABILITY_DIR = fileURLToPath(new URL("../oats-package/capabilities/aweb-messaging", import.meta.url));
const sha = (b) => createHash("sha256").update(b).digest("hex");

// Answers by subcommand, as the hook test's stand-in does, and logs every argv it is run with.
const CLIENT = `#!/usr/bin/env node
const { createHash } = require("node:crypto");
const { readFileSync, appendFileSync, writeFileSync } = require("node:fs");
const argv = process.argv.slice(2);
appendFileSync(process.env.AWEB_STANDIN_LOG, JSON.stringify(argv) + "\\n");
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
if (op === "fetch") console.log(JSON.stringify({ status: "installed", team_id: f.binding.team.id, alias: "dev-seat", certificate_id: f.call.arguments.certificate_id, cert_path: "/seat/crew.pem", ...stamp }));
if (op === "connect") console.log(JSON.stringify({ status: "connected", team_id: f.call.arguments.team_id, alias: "dev-seat", aweb_url: f.call.arguments.api_base, workspace_id: "ws-1", ...stamp }));
if (op === "wake") console.log(JSON.stringify({ status: "registered", home: f.binding.instance_home, identity_home: f.binding.seat_home, team_id: f.binding.team.id, delivery: f.binding.team.delivery.mode, runtime_delivery: f.binding.team.delivery.runtime_owner, ...stamp }));
`;

function deployment(t) {
  // The host's own files sit outside the deployment, as an operator's would.
  const fx0 = { files: {} };
  const fx = v2Deployment({
    t, name: "acme",
    souls: { dev: { soul: { work: "directory", capabilities: { "aweb.messaging": { from: "here" } } } } },
    capabilityDirs: { "aweb-messaging": CAPABILITY_DIR },
    workspace: { teams: { crew: { team: "crew:acme.com" } }, defaultTeam: "crew" },
    local: { settings: { "aweb.messaging": hostSettings(t, fx0) } },
  });
  return { fx, host: fx0.host, log: fx0.log };
}

/** The 13 host settings, naming files under a host directory made before the deployment. */
function hostSettings(t, out) {
  const host = realpathSync(mkdtempSync(join(tmpdir(), "aweb-host-")));
  t.after(() => rmSync(host, { recursive: true, force: true }));
  const file = (n, text, mode) => { const p = join(host, n); writeFileSync(p, text); if (mode) chmodSync(p, mode); return [p, sha(text)]; };
  const [client, clientSha] = file("aweb", CLIENT, 0o755);
  const [enr, enrSha] = file("enrollment.json", "{}\n");
  const [mem, memSha] = file("membership.json", "{}\n");
  out.host = host;
  out.log = join(host, "client.log");
  return {
    enrollment_identity_home: join(host, "m"), enrollment_id: "did:aw:m", enrollment_domain: "acme.com",
    enrollment_registry_url: "https://r.acme.com", enrollment_person: "did:aw:p", enrollment_result: enr, enrollment_result_sha256: enrSha,
    client_path: client, client_sha256: clientSha, team_reader_home: join(host, "r"), team_admission_home: join(host, "o"),
    membership_handback: mem, membership_handback_sha256: memSha,
  };
}

test("the kernel's spawn of a Codex agent with aweb.messaging runs create, issuance, admission, activation, connect and the wake registration with their checks, and succeeds", (t) => {
  const { fx, host, log } = deployment(t);
  const r = fx.cli(["spawn", "dev", "--name", "dev-seat", "--harness", "codex", "--no-launch", "--json"], { env: { AWEB_STANDIN_LOG: log } });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const home = join(fx.root, "dev", "instances", "dev-seat");
  assert.ok(!existsSync(join(home, ".oats-rollback-incomplete.json")), "nothing is rolled back");

  // Every read, check and effect ran through the pinned client, in order; create, connect and the
  // wake registration name the seat home.
  const calls = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(calls.map((a) => { const at = a.findIndex((x) => ["id", "team", "wake"].includes(x)); return a.slice(at, at + 3).join(" "); }), ["id team show-server", "id seat-binding preflight", "id seat-binding preflight", "id create --local", "id child invite", "id parent request", "id child receive", "id child approve", "id parent import", "id team add-member", "id team fetch-cert", "team connect --team", "wake register --registration-json"]);
  const seatHome = join(realpathSync(home), ".aweb-standing-seat");
  assert.deepEqual(calls[3].slice(0, 2), ["--identity-home", seatHome]);
  assert.deepEqual(calls[11].slice(0, 2), ["--identity-home", seatHome]);
  const W = join(realpathSync(home), ".aweb-seat-binding-v1", "10-registration.json");
  assert.deepEqual(calls[12].slice(0, 4), ["wake", "register", "--registration-json", W]);
  assert.deepEqual(JSON.parse(readFileSync(W, "utf8")), { home: realpathSync(home), identity_home: seatHome, delivery: "session", runtime_delivery: "external-session", primary_identity_home: seatHome });

  // The home holds the seat's binding artifacts and every step's intent and result.
  const steps = ["01", "02", "03", "04", "05", "06", "07", "08", "09", "10"].flatMap((n) => [`${n}-intent.json`, `${n}-result.json`]);
  assert.deepEqual(readdirSync(join(home, ".aweb-seat-binding-v1")).sort(), [...steps, "03-request.json", "10-registration.json", "binding-before_create.json", "binding-resolve.json"].sort());
  const effect = JSON.parse(readFileSync(join(home, ".aweb-seat-binding-v1", "01-intent.json"), "utf8"));
  const created = JSON.parse(readFileSync(join(home, ".aweb-seat-binding-v1", "01-result.json"), "utf8"));
  assert.equal(created.attempt_key, effect.call.attempt_key);
  assert.deepEqual(created.seat, { did_key: "did:key:z6MkS" });
  assert.equal(JSON.parse(readFileSync(join(home, ".aweb-seat-binding-v1", "10-result.json"), "utf8")).status, "registered");

  // Its launch gives the agent what its instructions run the client with.
  assert.deepEqual(JSON.parse(readFileSync(join(home, "instance.json"), "utf8")).launch.hooks.env, { AWEB_STANDING_CLIENT: join(host, "aweb"), AWEB_STANDING_IDENTITY_HOME: seatHome });

  // A later launch of it is the recorded one: the hook of every start changes nothing for it.
  const preview = fx.cli(["launch-config", "preview", "--home", home, "--json"], { env: { AWEB_STANDIN_LOG: log } });
  assert.equal(preview.status, 0, preview.stdout + preview.stderr);
  assert.match(preview.stdout, /AWEB_STANDING_IDENTITY_HOME/);
  assert.equal(readFileSync(log, "utf8").trim().split("\n").length, calls.length, "it asked the client nothing");
});

test("the kernel's spawn of a pi agent with aweb.messaging ends its start at the connect, and its launch loads aweb's pi extension", (t) => {
  const { fx, log } = deployment(t);
  const r = fx.cli(["spawn", "dev", "--name", "dev-seat", "--harness", "pi", "--no-launch", "--json"], { env: { AWEB_STANDIN_LOG: log } });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  const home = join(fx.root, "dev", "instances", "dev-seat");
  const calls = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(calls.filter((a) => a.includes("wake")), []);
  assert.equal(calls.at(-1).includes("connect"), true, JSON.stringify(calls.at(-1)));
  const { launch } = JSON.parse(readFileSync(join(home, "instance.json"), "utf8"));
  assert.equal(launch.hooks.env.AWEB_DELIVERY, "channel");
  // The extension the launch names is the capability's copy, which the home carries.
  const [, extension] = /^--extension '(.+)'$/.exec(launch.hooks.launch.pi) || [];
  assert.ok(extension?.startsWith(realpathSync(home)) && existsSync(extension), launch.hooks.launch.pi);
});

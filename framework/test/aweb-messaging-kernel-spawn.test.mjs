// aweb.messaging through the kernel's own spawn: the shipped capability directory, host settings in
// oats-local.yaml, the soul's default team mapped, and a stand-in client that answers the reads, the
// checks and every guarded effect. The spawn runs create, issuance, admission and activation with
// their checks, and refuses before connect; the kernel's rollback asks retire, which reconciles no started step, so
// the home is retained, quarantined, with the seat's partial start in it for `oats retire`.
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

test("the kernel's spawn of a soul with aweb.messaging runs create, issuance, admission and activation with their checks, is refused before connect, and its rollback retains the home with the partial seat", (t) => {
  const { fx, log } = deployment(t);
  const r = fx.cli(["spawn", "dev", "--name", "dev-seat", "--no-launch", "--json"], { env: { AWEB_STANDIN_LOG: log } });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  const { error } = r.json();
  assert.equal(error.code, "E_REQUIRED_HOOK_FAILED");
  assert.match(error.message, /aweb\.messaging spawn hook \(declared required\)/);
  // The operator reads the hook's whole refusal, whatever the length of the home's path.
  assert.match(error.message, /aweb\.messaging: seat_effect_guard_unavailable: the seat stops before connect: .* The seat is partial: .* No setting changes this; a client version with a guarded connect does\./);
  const home = join(fx.root, "dev", "instances", "dev-seat");
  assert.match(error.message, /rollback INCOMPLETE/);
  assert.ok(error.message.includes(`RETAINED at ${home}`), error.message);
  assert.match(error.message, /retire hook aweb\.messaging: reported incomplete cleanup \(seat_steps_unreconciled\)/);

  // The reads, create on the seat home and the check before issuance ran through the pinned client.
  const calls = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(calls.map((a) => a.slice(a.indexOf("id"), a.indexOf("id") + 3).join(" ")), ["id team show-server", "id seat-binding preflight", "id seat-binding preflight", "id create --local", "id seat-binding preflight", "id child invite", "id parent request", "id child receive", "id child approve", "id parent import", "id seat-binding preflight", "id team add-member", "id seat-binding preflight", "id team fetch-cert"]);
  const seatHome = join(realpathSync(home), ".aweb-standing-seat");
  assert.deepEqual(calls[3].slice(0, 2), ["--identity-home", seatHome]);

  // The home is quarantined for `oats retire`, with the seat's binding artifacts and the create's
  // intent and result in it, and retire's answer recorded.
  const marker = JSON.parse(readFileSync(join(home, ".oats-rollback-incomplete.json"), "utf8"));
  assert.deepEqual(marker.cleanup.outstanding.hooks, ["aweb.messaging"]);
  assert.deepEqual(marker.compensationReported, { "aweb.messaging": { retired: false, reason: "seat_steps_unreconciled" } });
  const steps = ["01", "02", "03", "04", "05", "06", "07", "08"].flatMap((n) => [`${n}-intent.json`, `${n}-result.json`]);
  assert.deepEqual(readdirSync(join(home, ".aweb-seat-binding-v1")).sort(), [...steps, "03-request.json", "binding-before_activation.json", "binding-before_admission.json", "binding-before_create.json", "binding-before_issue.json", "binding-resolve.json"].sort());
  const effect = JSON.parse(readFileSync(join(home, ".aweb-seat-binding-v1", "01-intent.json"), "utf8"));
  const created = JSON.parse(readFileSync(join(home, ".aweb-seat-binding-v1", "01-result.json"), "utf8"));
  assert.equal(created.attempt_key, effect.call.attempt_key);
  assert.deepEqual(created.seat, { did_key: "did:key:z6MkS" });
  assert.deepEqual(JSON.parse(readFileSync(join(home, ".aweb-seat-binding-v1", "binding-before_issue.json"), "utf8")).seat, { did_key: "did:key:z6MkS" });
});

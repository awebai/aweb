// aweb.messaging through the kernel's own spawn: the shipped capability directory, host settings in
// oats-local.yaml, the soul's default team mapped, and a stand-in client that answers the reads.
// The spawn refuses before create, the kernel rolls it back, and nothing is left: no instance home,
// no artifact directory, no receipt.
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
const { readFileSync, appendFileSync } = require("node:fs");
const argv = process.argv.slice(2);
appendFileSync(process.env.AWEB_STANDIN_LOG, JSON.stringify(argv) + "\\n");
if (argv.includes("show-server")) { console.log(JSON.stringify({ status: "ok", team_id: "crew:acme.com", server_url: "https://app.acme.com/api", registry_url: "https://r.acme.com" })); process.exit(0); }
const f = JSON.parse(readFileSync(argv[argv.indexOf("--expected-binding-file") + 1], "utf8"));
if (f.mode === "resolve") { console.log(JSON.stringify({ surface: f.surface, mode: "resolve", binding: { ...f.expected, issuer: { ...f.expected.issuer, did_key: "did:key:z6MkM" } } })); process.exit(0); }
console.log(JSON.stringify({ surface: f.surface, mode: "check", stage: f.stage, binding_id: f.binding.binding_id }));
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

test("the kernel's spawn of a soul with aweb.messaging is refused before create, rolled back, and leaves no home, no artifact directory and no receipt", (t) => {
  const { fx, log } = deployment(t);
  const r = fx.cli(["spawn", "dev", "--name", "dev-seat", "--no-launch", "--json"], { env: { AWEB_STANDIN_LOG: log } });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  const { error } = r.json();
  assert.equal(error.code, "E_REQUIRED_HOOK_FAILED");
  assert.match(error.message, /aweb\.messaging spawn hook \(declared required\)/);
  // The operator reads the hook's whole refusal, whatever the length of the home's path.
  assert.match(error.message, /aweb\.messaging: seat_effect_guard_unavailable: the seat stops before create: .* No setting changes this; a client version with a guarded create does\./);

  // The reads ran through the pinned client, and create never did.
  const calls = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(calls.map((a) => a.slice(a.indexOf("id"), a.indexOf("id") + 3).join(" ")), ["id team show-server", "id seat-binding preflight", "id seat-binding preflight"]);
  assert.ok(!calls.some((a) => a.includes("create")), "create is never run");

  // Nothing of the seat is left. The instance home is gone, so no artifact directory and no
  // marker under it. Beside the homes only the kernel's own rollback records remain (a failed
  // spawn's history and its retirement baseline), and none of them holds the binding or the receipt.
  const instances = join(fx.root, "dev", "instances");
  assert.equal(existsSync(join(instances, "dev-seat")), false, "the instance home is gone");
  assert.deepEqual(readdirSync(instances).sort(), [".oats-native-record", ".oats-retirement"]);
  const files = (d) => readdirSync(d).flatMap((n) => statSync(join(d, n)).isDirectory() ? files(join(d, n)) : [join(d, n)]);
  for (const f of files(instances)) {
    const text = readFileSync(f, "utf8");
    for (const seat of ["binding_id", "did:key:z6MkM", "aweb.messaging", "seat_home"]) assert.ok(!text.includes(seat), `${f} holds ${seat}`);
  }
});

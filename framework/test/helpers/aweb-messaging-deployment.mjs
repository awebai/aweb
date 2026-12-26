// A deployment whose soul has aweb.messaging, the shipped capability directory, with host settings that name a
// stand-in client: it answers the reads, the checks and every guarded effect of a seat's start.
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { v2Deployment } from "./v2-deployment.mjs";

const CAPABILITY_DIR = fileURLToPath(new URL("../../oats-package/capabilities/aweb-messaging", import.meta.url));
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

/** `local` is added to its oats-local.yaml. → `{ fx, host, log }`: the client is `<host>/aweb`, its calls `log`. */
export function awebMessagingDeployment(t, local = {}) {
  // The host's own files sit outside the deployment, as an operator's would.
  const fx0 = { files: {} };
  const fx = v2Deployment({
    t, name: "acme",
    souls: { dev: { soul: { work: "directory", capabilities: { "aweb.messaging": { from: "here" } } } } },
    capabilityDirs: { "aweb-messaging": CAPABILITY_DIR },
    workspace: { teams: { crew: { team: "crew:acme.com" } }, defaultTeam: "crew" },
    local: { ...local, settings: { "aweb.messaging": hostSettings(t, fx0) } },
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

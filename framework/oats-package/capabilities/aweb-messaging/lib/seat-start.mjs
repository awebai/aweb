// A seat's start (docs/design/oats-machine-identity.md §4; seat-binding r4). Every read the
// binding needs goes through the pinned client, from the homes the host settings name; the
// binding is published as receipt frame 1; then the start stops before its first effect while the
// native owner offers no guarded create (r4 §4: create must itself bind the expected home, intent
// and attempt). The same stop applies in every environment.
import { createHash, randomUUID } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { UnsafeArtifacts, ensureArtifactDir, writeDurable } from "./artifacts.mjs";
import { SEAT_HOME, artifactRefs, initialReceipt, receiptFits } from "./receipt.mjs";
import { readHostSettings } from "./settings.mjs";

const SURFACE = { name: "standing-seat-binding", version: 1 };

const refuse = (code, message) => ({ ok: false, code, message });
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

function fileDigest(path) {
  try { return sha256(readFileSync(path)); } catch { return null; }
}

/** JSON with object keys sorted, for comparing two documents by value. */
function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v && typeof v === "object") return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`;
  return JSON.stringify(v);
}

/** A native answer: its document, or the refusal it carried. */
function nativeAnswer(what, answer) {
  if (answer.status === 0 && answer.json && !answer.json.error) return { ok: true, json: answer.json };
  const error = answer.json?.error;
  if (error?.code) return refuse(error.code, `${what}: ${error.message ?? error.code}`);
  return refuse("seat_native_unreadable", `${what} exited ${answer.status} without an answer`);
}

/** The stop before an effect whose native guard does not exist. */
export const GUARD_UNAVAILABLE = (step) => refuse(
  "seat_effect_guard_unavailable",
  `the seat stops before ${step}: this version of the aweb client has no guarded ${step}, one that binds the expected seat home, intent and attempt. The reads passed; nothing was dispatched, and no seat exists. No setting changes this; a client version with a guarded ${step} does.`,
);

/** The checks that need no command and no service: the host settings, the team, and the bytes of
 *  the client, the enrollment result and the membership artifact they pin. */
export function checkLocal(settings, env) {
  const read = readHostSettings(settings, JSON.parse(env.OATS_SETTINGS_ORIGINS || "{}"));
  if (!read.ok) return read;
  const s = read.settings;

  const teamId = env.OATS_DEFAULT_TEAM_ID;
  const at = typeof teamId === "string" ? teamId.indexOf(":") : -1;
  if (at <= 0 || at === teamId.length - 1) {
    return refuse("seat_team_unmapped", "this soul's default team has no provider id here; a seat is admitted only to a mapped team");
  }
  const team = { id: teamId, name: teamId.slice(0, at), namespace: teamId.slice(at + 1) };

  const changed = clientChanged(s);
  if (changed) return changed;
  for (const [path, digest] of [["enrollment_result", "enrollment_result_sha256"], ["membership_handback", "membership_handback_sha256"]]) {
    if (fileDigest(s[path]) !== s[digest]) return refuse("seat_settings_mismatch", `${path} ${s[path]} does not hold the bytes ${digest} pins`);
  }
  return { ok: true, settings: s, team };
}

/** The refusal for a client whose bytes are not the pinned digest, or null when they are. */
function clientChanged(s) {
  if (fileDigest(s.client_path) === s.client_sha256) return null;
  return refuse("seat_client_mismatch", `${s.client_path} is not the client whose digest the host settings pin; it was not run`);
}

/**
 * Run the start. `run(argv)` runs one command and answers `{status, json}`; `publish(receipt)`
 * sends one receipt frame and returns once the kernel acknowledged it.
 */
export function startSeat({ env, run, publish }) {
  const local = checkLocal(JSON.parse(env.OATS_SETTINGS || "{}"), env);
  if (!local.ok) return local;
  const { settings: s, team } = local;

  const home = realpathSync(env.OATS_INSTANCE_HOME);
  let revision;
  try { revision = JSON.parse(readFileSync(join(home, "instance.json"), "utf8")).resolutionRevision; } catch { revision = undefined; }
  if (typeof revision !== "string" || !revision) return refuse("seat_soul_unresolved", "the instance record holds no resolution revision for this soul");

  // Every run of the client goes through here, so none runs without its bytes checked first.
  const native = (what, args) => clientChanged(s) ?? nativeAnswer(what, run([s.client_path, ...args]));

  const shown = native("team server record", ["--identity-home", s.team_reader_home, "id", "team", "show-server", "--team", team.name, "--namespace", team.namespace, "--json"]);
  if (!shown.ok) return shown;
  if (shown.json.team_id !== team.id) return refuse("seat_team_mismatch", `the reader home's server record is for ${shown.json.team_id}, not ${team.id}`);
  let origin;
  try { origin = new URL(shown.json.server_url).origin; } catch { return refuse("seat_team_mismatch", `the team's server record names no valid service (${shown.json.server_url})`); }

  const seatHome = join(home, SEAT_HOME);
  const candidate = {
    binding_id: randomUUID(),
    client: { path: s.client_path, sha256: s.client_sha256, edition: "standing", integration_contract: 1 },
    instance_home: home,
    seat_home: seatHome,
    issuer: { identity_home: s.enrollment_identity_home, id: s.enrollment_id, domain: s.enrollment_domain, registry_url: s.enrollment_registry_url, did_key: null },
    person: s.enrollment_person,
    enrollment: { path: s.enrollment_result, sha256: s.enrollment_result_sha256 },
    team: {
      id: team.id, namespace: team.namespace, name: team.name, registry_url: shown.json.registry_url,
      reader_home: s.team_reader_home, admission_home: s.team_admission_home,
      service_origin: origin, api_base: shown.json.server_url,
      delivery: { mode: "session", runtime_owner: "external-session", primary_identity_home: seatHome },
    },
    soul: { id: env.OATS_SOUL_ID, resolution_revision: revision },
  };

  const refs = artifactRefs(home);
  const check = (what, name, document) => {
    const file = writeDurable(refs.dir, name, JSON.stringify(document, null, 2) + "\n");
    return native(what, ["id", "seat-binding", "preflight", "--expected-binding-file", file, "--json"]);
  };
  try {
    ensureArtifactDir(refs.dir);

    const resolved = check("seat binding resolve", "binding-resolve.json", { surface: SURFACE, mode: "resolve", expected: candidate });
    if (!resolved.ok) return resolved;
    const binding = resolved.json.binding;
    const asCandidate = { ...binding, issuer: { ...binding?.issuer, did_key: null } };
    if (canonical(asCandidate) !== canonical(candidate) || typeof binding.issuer.did_key !== "string") {
      return refuse("seat_binding_changed", "the resolved binding differs from the expected one in more than the machine's key");
    }

    const fits = receiptFits(binding);
    if (!fits.ok) return refuse("seat_receipt_too_large", fits.message);
    publish(initialReceipt(binding));

    const created = check("seat binding before_create", "binding-before_create.json", {
      surface: SURFACE, mode: "check", stage: "before_create", binding,
      membership: { path: s.membership_handback, sha256: s.membership_handback_sha256 },
    });
    if (!created.ok) return created;
  } catch (e) {
    if (e instanceof UnsafeArtifacts) return refuse("seat_artifacts_unsafe", e.message);
    throw e;
  }
  return GUARD_UNAVAILABLE("create");
}

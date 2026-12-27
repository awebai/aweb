// A seat's start (docs/design/oats-machine-identity.md §4; seat-binding r4). Every read the
// binding needs goes through the pinned client, from the homes the host settings name; the
// binding is published as receipt frame 1. Then each effect the native client guards runs in r4
// §4's order, after its own check: create; the check before issuance; invite, request, receive,
// approve and import (docs/design/aweb-cli.md, the guarded rows); the check before admission;
// admit; the check before activation; the certificate step, the seat's fetch of its admitted
// certificate; connect, the seat's connect to the bound service; and wake, the seat's
// registration with the standing wake broker, unless the harness loads aweb's channel (NATIVE). Each effect is published
// intended with its attempt and intent before it runs, and done with its answer after; a start
// that runs them all is complete. A hosted team, whose key stays with the service, admits the seat
// by the seat's own accept of the invitation the service minted for its key (coordinator dc08bf04,
// 25d6d123): the start mints it as the person, and runs the same accept again while the service
// answers it pending. A team whose key is held on another computer admits the
// seat by hand-off (coordinator a5ac1c53, f9fc5e44): the start hands the admit effect's input to
// that key's holder through a private directory and waits within the hook for its guarded
// admission's answer there. The start never assumes who that holder is.
import { createHash, randomUUID } from "node:crypto";
import { lstatSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { UnsafeArtifacts, ensureArtifactDir, writeDurable } from "./artifacts.mjs";
import { SEAT_HOME, artifactRefs, initialReceipt, receiptFits, withStep } from "./receipt.mjs";
import { readHostSettings } from "./settings.mjs";
import { isStreamBridge } from "./stream-bridge.mjs";

const shellQuoted = (word) => `'${word.replaceAll("'", `'\\''`)}'`;
// The harnesses that load aweb's own channel, built into this capability (scripts/check-aweb-channel-plugin.sh)
// and so in every home that has it: the seat's binding names that delivery, and the launch loads it.
// Claude Code's plugin is packages/channel-standing (Claude names a plugin loaded from a directory
// `@inline`); pi's extension is packages/pi-standing, and since pi also loads any copy its own
// settings install, the launch names its copy (AWEB_STANDING_PI_EXTENSION) and only that one serves
// the seat. Any other harness is woken by the broker.
const PI_EXTENSION = fileURLToPath(new URL("../pi-extension/index.js", import.meta.url));
const NATIVE = {
  __proto__: null,
  claude: { delivery: "native-channel", launch: `--plugin-dir ${shellQuoted(fileURLToPath(new URL("../plugin", import.meta.url)))} --dangerously-load-development-channels plugin:aweb-channel-standing@inline`, env: {} },
  pi: { delivery: "native-pi", launch: `--extension ${shellQuoted(PI_EXTENSION)}`, env: { AWEB_STANDING_PI_EXTENSION: PI_EXTENSION } },
};
// A program's seat has no session: nothing wakes it, so the broker has nothing to register. Its
// binding names a delivery that the broker does not make, of the closed set that every client knows.
const PROGRAM_DELIVERY = NATIVE.claude.delivery;
/** The soul in a program's binding: it has none. */
const NO_SOUL = "program";
/** The label of a program's seat in its team, as the client sends it at the connect. */
const PROGRAM_LABEL = "program";
const SURFACE = { name: "standing-seat-binding", version: 1 };

/** The time limit of one native run. */
export const NATIVE_TIMEOUT_MS = 30_000;
/** A guarded effect's limit: past the create's own 60-second deadline for its checks
 *  (docs/design/aweb-cli.md, "The guarded local create"), with time left for its local writes. The
 *  issuance effects set no deadline of their own and make the same checks, so they have the same. */
export const EFFECT_TIMEOUT_MS = 75_000;
/** How long the seat's invitation stays open: the whole start runs inside the hook's budget. */
export const INVITE_EXPIRES_SECONDS = 3600;
/** The kernel's time limit for this hook (framework/lib/core.mjs RECEIPT_HOOK_TIMEOUT_MS), the
 *  budget a run's start is decided against. The kernel starts its timer earlier and stays the hard
 *  limit. */
export const HOOK_BUDGET_MS = 240_000;
/** The time a run leaves after its limit for the receipt frame that follows it and the hook's exit. */
export const AFTER_RUN_MS = 5_000;
/** The limit of one hosted accept run: short enough that a pending accept can run again inside the
 *  hook. A run it ends keeps native's retained original request for the same intent. */
export const ACCEPT_TIMEOUT_MS = 30_000;
/** The limit of one asking of the team's key holder: past the 30 seconds in which the client
 *  answers (docs/design/aweb-cli.md). */
export const KEY_HOLDER_TIMEOUT_MS = 35_000;
/** The limit of each step after a key holder's admission (certificate, connect and wake). An asking
 *  starts only with all three left: an agent it admits is one that starts. */
export const FINISH_TIMEOUT_MS = 30_000;
const FINISH_MS = 3 * FINISH_TIMEOUT_MS;
/** The key holder's computer has not answered yet, or the service both reach has not: ask again. */
const ASK_AGAIN = new Set(["key_holder_waiting", "seat_binding_unavailable"]);
/** How often the start looks for the hand-off's answer while it waits. */
export const ANSWER_POLL_MS = 1_000;
/** The wait before a pending accept runs again, when the service names none, and the least wait. */
export const PENDING_RETRY_MS = 2_000;
const CREATED = new Set(["created", "resumed", "already_exists"]);
const ISSUED = new Set(["done", "replayed"]);
const ADMITTED = new Set(["admitted", "recovered", "already_admitted"]);
const INSTALLED = new Set(["installed", "already_installed"]);
const CONNECTED = new Set(["connected"]);
const REGISTERED = new Set(["registered", "already_registered"]);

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

/** A native answer: its document and the bytes it printed, or the refusal it carried. */
function nativeAnswer(what, answer) {
  if (answer.status === 0 && answer.json && !answer.json.error) return { ok: true, json: answer.json, stdout: answer.stdout };
  const error = answer.json?.error;
  if (error?.code) return { ...refuse(error.code, `${what}: ${error.message ?? error.code}`), said: error.message ?? error.code };
  return refuse("seat_native_unreadable", `${what} exited ${answer.status} without an answer`);
}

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
  if (s.team_admission_handoff !== undefined) {
    // The hand-off directory carries the seat's admit request and its admission: this operator's own, closed to others.
    const st = lstatSync(s.team_admission_handoff, { throwIfNoEntry: false });
    if (!st?.isDirectory() || st.uid !== process.getuid() || (st.mode & 0o077) !== 0) {
      return refuse("seat_settings_invalid", `team_admission_handoff ${s.team_admission_handoff} must be a real directory this operator owns, closed to others`);
    }
  }
  return { ok: true, settings: s, team };
}

/** The refusal for a client whose bytes are not the pinned digest, or null when they are. */
function clientChanged(s) {
  if (fileDigest(s.client_path) === s.client_sha256) return null;
  return refuse("seat_client_mismatch", `${s.client_path} is not the client whose digest the host settings pin; it was not run`);
}

/** The create's answer when it is this attempt's, done: the operation, binding, attempt and intent
 *  its input named, a done status and the seat's key; otherwise why it is not. */
function createdSeat(answer, { bindingId, attemptKey, intentSha256 }) {
  const json = answer.json;
  const fields = { mode: "effect", operation: "create", binding_id: bindingId, attempt_key: attemptKey, intent_sha256: intentSha256 };
  if (canonical(json?.surface) !== canonical(SURFACE)) return { why: "for another surface" };
  for (const [k, v] of Object.entries(fields)) if (json[k] !== v) return { why: `with ${k} ${JSON.stringify(json[k])}, not ${JSON.stringify(v)}` };
  if (!CREATED.has(json.status)) return { why: `with the status ${JSON.stringify(json.status)}` };
  const didKey = json.seat?.did_key;
  if (typeof didKey !== "string" || !didKey.startsWith("did:key:")) return { why: "with no seat key" };
  return { kept: JSON.stringify(json, null, 2) + "\n", json };
}

/** An issuance effect's JSON answer when it is this attempt's, done (docs/design/aweb-cli.md, the
 *  guarded rows: the command's JSON with the binding, attempt, intent and `done|replayed`). */
function issuedAnswer(answer, { bindingId, attemptKey, intentSha256 }, statuses = ISSUED) {
  const json = answer.json;
  const fields = { binding_id: bindingId, attempt_key: attemptKey, intent_sha256: intentSha256 };
  for (const [k, v] of Object.entries(fields)) if (json[k] !== v) return { why: `with ${k} ${JSON.stringify(json[k])}, not ${JSON.stringify(v)}` };
  if (!statuses.has(json.status)) return { why: `with the status ${JSON.stringify(json.status)}` };
  return { kept: JSON.stringify(json, null, 2) + "\n", json };
}

/** Why an effect's answer is not of this attempt's stamp, or null when it is. */
function stampDiffers(json, fields) {
  if (canonical(json?.surface) !== canonical(SURFACE)) return "for another surface";
  for (const [k, v] of Object.entries(fields)) if (json[k] !== v) return `with ${k} ${JSON.stringify(json[k])}, not ${JSON.stringify(v)}`;
  return null;
}

const admissionPending = (binding, seat) => refuse("seat_admission_pending", `the admission of ${seat.did_key} to ${binding.team.id} is pending: its registration is not known yet, and the same intent continues it`);
const admissionNotCurrent = (binding, seat, registration) => refuse("seat_admission_not_current", `the admission of ${seat.did_key} to ${binding.team.id} is not current (${registration}): the operator decides, and no new attempt is made`);

/** The guarded admission's answer when it is this attempt's (docs/design/aweb-cli.md, the guarded
 *  O4 row): of the seat, to the bound team at its registry. Admitted, recovered or already admitted
 *  with a current registration is done, and its exact stdout is the owner's receipt. Pending is not
 *  done yet, and the same intent continues it; not current is the operator's. Each of those leaves
 *  the step intended. */
export function admittedSeat(binding, seat, operation = "admit") {
  return (answer, { bindingId, attemptKey, intentSha256 }) => {
    const json = answer.json;
    const differs = stampDiffers(json, { mode: "effect", operation, binding_id: bindingId, attempt_key: attemptKey, intent_sha256: intentSha256 });
    if (differs) return { why: differs };
    const admission = { team_id: binding.team.id, registry_url: binding.team.registry_url, member_did_key: seat.did_key };
    for (const [k, v] of Object.entries(admission)) if (json.admission?.[k] !== v) return { why: `with admission.${k} ${JSON.stringify(json.admission?.[k])}, not ${JSON.stringify(v)}` };
    if (json.status === "pending") return { refusal: admissionPending(binding, seat) };
    if (json.status === "not_current") return { refusal: admissionNotCurrent(binding, seat, json.registration) };
    if (!ADMITTED.has(json.status) || json.registration !== "current") return { why: `with the status ${JSON.stringify(json.status)} and registration ${JSON.stringify(json.registration)}` };
    if (typeof answer.stdout !== "string" || answer.stdout === "") return { why: "with no stdout to keep as the owner's receipt" };
    return { kept: answer.stdout, json };
  };
}

const PENDING_REASONS = new Set(["unsettled", "unavailable", "transport_uncertain"]);
const SLOT_IDS = ["invite_id", "admission_id", "certificate_id"];
// The pending variant's members, each required, the last three nullable (the guarded accept).
const PENDING_MEMBERS = ["surface", "mode", "operation", "binding_id", "attempt_key", "intent_sha256", "status", "registration", "reason", "result", "retry_after_seconds"];
const sameMembers = (object, members) => canonical(Object.keys(object).sort()) === canonical([...members].sort());

/** The hosted accept's answer when it is this attempt's (the guarded accept): its pending and not
 *  current variants are read first, and have no admission. Not current is the operator's. Pending
 *  is closed: registration unknown, one of its reasons, the slot's ids or none yet, and the
 *  service's wait in whole seconds or none. It is not done, and the same intent runs again after
 *  that wait, never shorter than PENDING_RETRY_MS. Once an answer names its slot's ids, every later
 *  answer is of that slot, and the admitted one is of its certificate. Otherwise the answer is read
 *  as the controller's admission is. */
function acceptedSeat(binding, seat) {
  const settled = admittedSeat(binding, seat, "accept");
  let slot = null;
  return (answer, attempt) => {
    const json = answer.json;
    if (json?.status !== "pending" && json?.status !== "not_current") {
      const done = settled(answer, attempt);
      if (done.kept === undefined) return done;
      // The whole Admission: the certificate's id and the digest of its file, which activation reads.
      const { certificate_id: id, certificate_sha256: digest } = json.admission;
      if (typeof id !== "string" || id === "") return { why: `with admission.certificate_id ${JSON.stringify(id)}` };
      if (typeof digest !== "string" || !/^[0-9a-f]{64}$/.test(digest)) return { why: `with admission.certificate_sha256 ${JSON.stringify(digest)}` };
      if (slot && id !== slot.certificate_id) return { why: `with admission.certificate_id ${JSON.stringify(id)}, not the ${JSON.stringify(slot.certificate_id)} its pending answer gave` };
      return done;
    }
    const differs = stampDiffers(json, { mode: "effect", operation: "accept", binding_id: attempt.bindingId, attempt_key: attempt.attemptKey, intent_sha256: attempt.intentSha256 });
    if (differs) return { why: differs };
    if (json.status === "not_current") return { refusal: admissionNotCurrent(binding, seat, json.registration) };
    if (!sameMembers(json, PENDING_MEMBERS)) return { why: `pending, with the members ${Object.keys(json).sort().join(", ")}, not ${[...PENDING_MEMBERS].sort().join(", ")}` };
    if (json.registration !== "unknown") return { why: `pending, with registration ${JSON.stringify(json.registration)}` };
    if (!PENDING_REASONS.has(json.reason)) return { why: `pending, with the reason ${JSON.stringify(json.reason)}` };
    const { result } = json;
    if (result !== null && !(typeof result === "object" && !Array.isArray(result) && sameMembers(result, SLOT_IDS) && SLOT_IDS.every((k) => typeof result[k] === "string" && result[k] !== ""))) return { why: `pending, with the result ${JSON.stringify(result)}` };
    if (result !== null && slot && SLOT_IDS.some((k) => result[k] !== slot[k])) return { why: `pending, with the result ${JSON.stringify(result)}, not the ${JSON.stringify(slot)} an earlier answer gave` };
    slot ??= result && Object.fromEntries(SLOT_IDS.map((k) => [k, result[k]]));
    const after = json.retry_after_seconds;
    if (after !== null && !(Number.isInteger(after) && after >= 0)) return { why: `pending, with the wait ${JSON.stringify(after)}` };
    // A wait past any exact number of milliseconds is past the hook's window.
    const waitMs = after === null ? PENDING_RETRY_MS : Number.isSafeInteger(after * 1000) ? Math.max(after * 1000, PENDING_RETRY_MS) : Infinity;
    return { pending: { waitMs, refusal: admissionPending(binding, seat) } };
  };
}

/** The guarded fetch's answer when it is this attempt's, done (docs/design/aweb-cli.md, the guarded
 *  fetch row): the admitted certificate, of the bound team under the seat's name, installed. */
function installedCertificate(binding, admission, alias) {
  return (answer, attempt) => {
    const done = issuedAnswer(answer, attempt, INSTALLED);
    if (done.kept === undefined) return done;
    const expected = { team_id: binding.team.id, certificate_id: admission.certificate_id, alias };
    for (const [k, v] of Object.entries(expected)) if (done.json[k] !== v) return { why: `with ${k} ${JSON.stringify(done.json[k])}, not ${JSON.stringify(v)}` };
    if (typeof done.json.cert_path !== "string" || done.json.cert_path === "") return { why: "with no installed certificate path" };
    return done;
  };
}

/** An answer of this attempt, done, whose named fields are the expected values. */
function doneWith(statuses, expected) {
  return (answer, attempt) => {
    const done = issuedAnswer(answer, attempt, statuses);
    if (done.kept === undefined) return done;
    for (const [k, v] of Object.entries(expected)) if (done.json[k] !== v) return { why: `with ${k} ${JSON.stringify(done.json[k])}, not ${JSON.stringify(v)}` };
    return done;
  };
}

/** The guarded approve's answer: the canonical response body and exactly one LF. The body alone is
 *  the response file (r4 §5). */
function approvedResponse(answer) {
  const out = typeof answer.stdout === "string" ? answer.stdout : "";
  if (!out.endsWith("\n") || out.length < 2 || out.endsWith("\n\n")) return { why: "without a response body and exactly one LF" };
  return { kept: out.slice(0, -1) };
}

/** Whether the hand-off's answer has arrived: a regular file, not a link, at 0600. */
function delivered(path) {
  const st = lstatSync(path, { throwIfNoEntry: false });
  return Boolean(st?.isFile() && (st.mode & 0o777) === 0o600);
}

/** A regular file's bytes, read without following a link: public material the start hands off.
 *  Anything else is an unsafe artifact. */
function regularBytes(path) {
  const st = lstatSync(path, { throwIfNoEntry: false });
  if (!st?.isFile()) throw new UnsafeArtifacts(`${path} is not a regular file`);
  return readFileSync(path);
}

/** Block this thread for `ms` milliseconds. */
export function sleepFor(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * Run the start. `run(argv, {timeoutMs})` runs one command and answers `{status, json}`;
 * `publish(receipt)` sends one receipt frame and returns once the kernel acknowledged it; `now()`
 * reads a monotonic clock in milliseconds, and `sleep(ms)` waits.
 *
 * With `program`, the seat is a program's, which is no agent (lib/programs.mjs of the framework): it has
 * no soul, no instance record and no wake, so the start ends at the connect. `program.created(seatHome)`
 * runs as soon as the seat's home exists, before anything acts from it.
 */
export function startSeat({ env, run, publish, now = () => performance.now(), sleep = sleepFor, program = null }) {
  const started = now();
  // Whether `ms`, and the time after a run, are still left of the hook's budget.
  const leaves = (ms) => HOOK_BUDGET_MS - (now() - started) >= ms + AFTER_RUN_MS;
  // A run starts only when its whole limit, and the time after it, is left of the hook's budget.
  const outOfTime = (before, limitMs, after) => (leaves(limitMs) ? null : refuse(
    "seat_start_out_of_time",
    `the seat stops ${before}: less than the ${limitMs / 1000} s it needs and ${AFTER_RUN_MS / 1000} s after it are left of the spawn hook's ${HOOK_BUDGET_MS / 1000} s, and the kernel would end the hook inside it. ${after}`,
  ));
  const local = checkLocal(JSON.parse(env.OATS_SETTINGS || "{}"), env);
  if (!local.ok) return local;
  const { settings: s, team } = local;
  // The seat's name in the team is the instance's.
  const alias = env.OATS_INSTANCE;
  if (typeof alias !== "string" || alias === "") return refuse("seat_instance_unnamed", "the kernel named no instance (OATS_INSTANCE): the seat is admitted to the team under the instance's name");

  const home = realpathSync(env.OATS_INSTANCE_HOME);
  let revision;
  if (program) revision = NO_SOUL;
  else try { revision = JSON.parse(readFileSync(join(home, "instance.json"), "utf8")).resolutionRevision; } catch { revision = undefined; }
  if (typeof revision !== "string" || !revision) return refuse("seat_soul_unresolved", "the instance record holds no resolution revision for this soul");

  // Every run of the client goes through here, so none runs without its bytes checked first.
  const native = (what, args, timeoutMs = NATIVE_TIMEOUT_MS) => clientChanged(s) ?? nativeAnswer(what, run([s.client_path, ...args], { timeoutMs }));

  // The team is read from its reader home, or, with none, by the bound person as a member, at the
  // enrollment's domain, which the person's chain is held to.
  const reader = s.team_reader_home !== undefined
    ? ["--identity-home", s.team_reader_home, "id", "team", "show-server", "--team", team.name, "--namespace", team.namespace]
    : ["id", "team", "show-server", "--team", team.name, "--namespace", team.namespace, "--human", s.enrollment_person, "--human-domain", s.enrollment_domain];
  const shown = native("team server record", [...reader, "--json"]);
  if (!shown.ok) return shown;
  if (shown.json.team_id !== team.id) return refuse("seat_team_mismatch", `the team reader's server record is for ${shown.json.team_id}, not ${team.id}`);
  let origin;
  try { origin = new URL(shown.json.server_url).origin; } catch { return refuse("seat_team_mismatch", `the team's server record names no valid service (${shown.json.server_url})`); }

  const seatHome = join(home, SEAT_HOME);
  const harness = env.OATS_HARNESS, channel = program ? { delivery: PROGRAM_DELIVERY } : NATIVE[harness];
  const hosted = s.hosted_invitation_file !== undefined;
  const handoff = s.team_admission_handoff, founder = s.team_founder_home, keyHolder = s.team_key_holder;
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
      reader_home: s.team_reader_home ?? null,
      ...(hosted ? { admission: "hosted", admission_home: null } : handoff || founder || keyHolder ? { admission: "handoff", admission_home: null } : { admission_home: s.team_admission_home }),
      service_origin: origin, api_base: shown.json.server_url,
      delivery: { ...(channel ? { mode: channel.delivery, runtime_owner: channel.delivery } : { mode: "session", runtime_owner: "external-session" }), primary_identity_home: seatHome },
    },
    soul: { id: program ? NO_SOUL : env.OATS_SOUL_ID, resolution_revision: revision },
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
    let receipt = initialReceipt(binding);
    publish(receipt);

    const membership = { path: s.membership_handback, sha256: s.membership_handback_sha256 };
    const creatable = check("seat binding before_create", "binding-before_create.json", { surface: SURFACE, mode: "check", stage: "before_create", binding, membership });
    if (!creatable.ok) return creatable;

    // Each guarded effect (docs/design/aweb-cli.md, "The guarded local create" and the guarded
    // rows): its input is the step's intent file, whose exact bytes are the attempt's intent, and
    // the step is published intended with its attempt before it runs. From then on only this
    // attempt's done answer moves it: a refusal or an unknown outcome leaves it intended, for its
    // native owner's record. `argv(intentPath)` is the run; `read(answer, attempt)` takes a done
    // answer to the bytes kept as the step's result, or says why it is not one, or that it is
    // pending. An effect that `replays` runs the same intent again after a pending answer's wait,
    // while a whole run still fits, and so does one whose refusal's code is in `askAgain`; any other
    // pending answer stops it. `keepMs` is what each run leaves of the budget for the steps after it.
    const effect = (step, { operation = step, seat, args, prior = null, withMembership = false, evidence, limitMs = EFFECT_TIMEOUT_MS, replays = false, askAgain, keepMs = 0, argv, dispatch, read }) => {
      const early = outOfTime(`before ${step}`, limitMs + keepMs, step === "create" ? "Create was not run, and no seat exists." : `${step} was not run.`);
      if (early) return early;
      const attemptKey = randomUUID();
      const input = JSON.stringify({ surface: SURFACE, mode: "effect", binding, seat, call: { operation, attempt_key: attemptKey, arguments: args }, prior, membership: withMembership ? membership : null, ...(evidence ? { evidence } : {}) }, null, 2) + "\n";
      const intentPath = writeDurable(refs.dir, basename(refs.intent(step)), input);
      const intent = { path: intentPath, sha256: sha256(input) };
      receipt = withStep(receipt, step, { state: "intended", attempt_key: attemptKey, intent });
      publish(receipt);
      // The kernel's acknowledgement of the intent may itself take time: the budget is read again.
      const late = outOfTime(`before ${step}`, limitMs + keepMs, `${step} was not run; its intent stays published, intended, and nothing of it was dispatched.`);
      if (late) return late;
      const stays = (r) => ({ ...r, message: `${r.message}; ${step} stays intended, for its native owner's record of this attempt` });
      let done;
      for (;;) {
        // A wait may overrun: the budget is read again before each run after one.
        if (done?.pending && !leaves(limitMs)) return stays(done.pending.refusal);
        const answer = dispatch ? dispatch(input) : native(`seat ${step}`, argv(intentPath), limitMs);
        if (!answer.ok && askAgain?.has(answer.code) && leaves(PENDING_RETRY_MS + limitMs + keepMs)) {
          sleep(PENDING_RETRY_MS);
          if (leaves(limitMs + keepMs)) continue;
        }
        // Whoever starts an agent is told what the key holder's command says, as it says it.
        if (!answer.ok) return askAgain && answer.said ? { ...refuse(answer.code, answer.said), refusal: answer.said } : stays(answer);
        done = read(answer, { bindingId: binding.binding_id, attemptKey, intentSha256: intent.sha256 });
        if (!done.pending) break;
        if (!replays || !leaves(done.pending.waitMs + limitMs)) return stays(done.pending.refusal);
        sleep(done.pending.waitMs);
      }
      if (done.refusal) return stays(done.refusal);
      if (done.kept === undefined) return stays(refuse("seat_native_unreadable", `seat ${step} answered ${done.why}`));
      const resultPath = writeDurable(refs.dir, basename(refs.result(step)), done.kept);
      receipt = withStep(receipt, step, { state: "done", attempt_key: attemptKey, intent, result: { path: resultPath, sha256: sha256(done.kept) } });
      publish(receipt);
      return { ok: true, json: done.json, intent, result: { path: resultPath, sha256: sha256(done.kept) } };
    };
    const M = binding.issuer.identity_home;

    const created = effect("create", {
      seat: null, args: {}, withMembership: true, read: createdSeat,
      argv: (f) => ["--identity-home", seatHome, "id", "create", "--local", "--expected-binding-file", f, "--json"],
    });
    if (!created.ok) return created;
    program?.created(seatHome);
    const seat = { did_key: created.json.seat.did_key };

    const ISSUED_PARTIAL = "The seat is partial: retire keeps its home until it is reconciled.";

    const recipient = `seat ${binding.binding_id}`;
    const invited = effect("invite", {
      seat, args: { kind: "agent", recipient, expires_seconds: INVITE_EXPIRES_SECONDS }, withMembership: true, read: issuedAnswer,
      argv: (f) => ["--identity-home", M, "id", "child", "invite", "--kind", "agent", "--recipient", recipient, "--expires", `${INVITE_EXPIRES_SECONDS}s`, "--expected-binding-file", f, "--json"],
    });
    if (!invited.ok) return invited;

    // Q, the request file, is fixed beside the step's own files; the native request publishes it.
    const q = join(refs.dir, "03-request.json");
    const requestArgs = { domain: binding.issuer.domain, invitation_id: invited.json.invitation_id, parent: binding.issuer.id, out: q };
    const requested = effect("request", {
      seat, args: requestArgs, read: (answer, attempt) => {
        const done = issuedAnswer(answer, attempt);
        if (done.kept === undefined) return done;
        return fileDigest(q) ? done : { why: `done, with no request file at ${q}` };
      },
      argv: (f) => ["--identity-home", seatHome, "id", "parent", "request", "--domain", requestArgs.domain, "--parent", requestArgs.parent, "--invitation-id", requestArgs.invitation_id, "--out", q, "--expected-binding-file", f, "--json"],
    });
    if (!requested.ok) return requested;
    const requestFile = { path: q, sha256: fileDigest(q) };
    const prior = { request_id: requested.json.request_id, request_file: requestFile };

    const received = effect("receive", {
      seat, args: { request_file: requestFile }, prior, read: issuedAnswer,
      argv: (f) => ["--identity-home", M, "id", "child", "receive", q, "--expected-binding-file", f, "--json"],
    });
    if (!received.ok) return received;

    const approved = effect("approve", {
      seat, args: { request_id: prior.request_id, out: "-" }, prior, withMembership: true, read: approvedResponse,
      argv: (f) => ["--identity-home", M, "id", "child", "approve", prior.request_id, "--out", "-", "--expected-binding-file", f, "--json"],
    });
    if (!approved.ok) return approved;

    const imported = effect("import", {
      seat, args: { response_file: approved.result, domain: binding.issuer.domain, registry_url: binding.issuer.registry_url }, prior, read: issuedAnswer,
      argv: (f) => ["--identity-home", seatHome, "id", "parent", "import", approved.result.path, "--domain", binding.issuer.domain, "--registry", binding.issuer.registry_url, "--expected-binding-file", f, "--json"],
    });
    if (!imported.ok) return imported;

    let admitted;
    if (hosted) {
      // The service mints the seat's invitation, for the key create answered, to the person as a
      // member of the team, under the instance's name: a service that signs for a person whose key
      // it holds signs only an invitation that names the agent. The client alone writes and reads
      // it: it is a bearer token.
      const invitation = s.hosted_invitation_file;
      const late = outOfTime("before its invitation", NATIVE_TIMEOUT_MS + ACCEPT_TIMEOUT_MS, ISSUED_PARTIAL);
      if (late) return late;
      // On an owner's act nobody is signed in to mint: the service gave the invitation with the act,
      // and the client, proving the act again, writes that one. The machine then states the seat at the accept.
      const act = s.owner_act_file;
      const minted = act !== undefined
        ? native("the invitation", ["team", "invite-agent", "--service", binding.team.api_base, "--team", binding.team.id, "--out", invitation, "--owner-act", act, "--json"])
        : native("the invitation", ["team", "invite-agent", "--service", binding.team.api_base, "--team", binding.team.id, "--request", q, "--response", approved.result.path, "--out", invitation, "--name", alias, "--human", binding.person, "--human-domain", binding.issuer.domain, "--json"]);
      if (!minted.ok) return refuse(minted.code, `${minted.message}: admit was not started. ${ISSUED_PARTIAL}`);
      // admit, as the seat's accept of that invitation from its own home, to the bound team at the
      // bound service, under the instance's name. A pending accept runs again with the same intent.
      const acceptArgs = { team: binding.team.name, namespace: binding.team.namespace, name: alias, api_base: binding.team.api_base, invitation_file: invitation };
      admitted = effect("admit", {
        operation: "accept", seat, args: acceptArgs, withMembership: true, limitMs: ACCEPT_TIMEOUT_MS, replays: true, read: acceptedSeat(binding, seat),
        argv: (f) => ["--identity-home", seatHome, "id", "team", "accept-invitation", "--team", acceptArgs.team, "--namespace", acceptArgs.namespace, "--name", acceptArgs.name, "--service", acceptArgs.api_base, "--invitation-file", invitation, "--expected-binding-file", f, ...(act !== undefined ? ["--owner-act", act] : []), "--json"],
      });
    } else if (handoff || founder || keyHolder) {
      // admit, by the key's holder elsewhere: the request is the admit effect's input, handed off
      // under the binding's name; the holder runs the guarded admission where the key is and writes
      // its exact stdout beside it. The start waits for it while the hook has room. A founder home on
      // this computer is that holder, and the start runs its guarded admission of the same input. The
      // team's key holder, on its founder's computer, is asked as this machine through the team's
      // service, again and again while the hook has room.
      const request = `${binding.binding_id}.admit.json`;
      const reply = handoff && join(handoff, `${binding.binding_id}.admit-answer.json`);
      const admitArgs = { team: binding.team.name, namespace: binding.team.namespace, did: seat.did_key, name: alias, registry_url: binding.team.registry_url };
      // The holder is on another computer and reads nothing on this one: the request carries the
      // seat's installed chain, as an ID chain header, and the person's hand-back, both public, inside
      // the bytes its digest covers. The holder verifies the chain against the registry.
      const handback = regularBytes(membership.path);
      if (sha256(handback) !== membership.sha256) return refuse("seat_settings_mismatch", `membership_handback ${membership.path} no longer holds the bytes membership_handback_sha256 pins`);
      const evidence = {
        seat_chain: regularBytes(join(seatHome, "id-chain.json")).toString("base64url"),
        membership: handback.toString("base64"),
      };
      admitted = effect("admit", {
        seat, args: admitArgs, withMembership: true, evidence, read: admittedSeat(binding, seat, "admit"),
        ...(keyHolder ? { limitMs: KEY_HOLDER_TIMEOUT_MS, keepMs: FINISH_MS, askAgain: ASK_AGAIN } : {}),
        argv: (f) => ["id", "team", "add-member", "--team", admitArgs.team, "--namespace", admitArgs.namespace, "--did", admitArgs.did, "--name", admitArgs.name, "--local", "--expected-binding-file", f, ...(keyHolder ? ["--key-holder"] : ["--founder-home", founder]), "--json"],
        dispatch: founder || keyHolder ? undefined : (input) => {
          writeDurable(handoff, request, input);
          while (!delivered(reply)) {
            if (!leaves(ANSWER_POLL_MS)) return refuse("seat_admission_unanswered", `no admission answered the admit request ${join(handoff, request)} at ${reply} while the spawn hook had room`);
            sleep(ANSWER_POLL_MS);
          }
          const stdout = readFileSync(reply, "utf8");
          let json;
          try { json = JSON.parse(stdout); } catch { return refuse("seat_native_unreadable", `the admission at ${reply} is not one JSON answer`); }
          return nativeAnswer(`the admission at ${reply}`, { status: 0, json, stdout });
        },
      });
    } else {
      // admit, in the team key's home: the seat's key, to the bound team, under the instance's name.
      const T = binding.team.admission_home;
      const admitArgs = { team: binding.team.name, namespace: binding.team.namespace, did: seat.did_key, name: alias, registry_url: binding.team.registry_url };
      admitted = effect("admit", {
        seat, args: admitArgs, withMembership: true, read: admittedSeat(binding, seat, "admit"),
        argv: (f) => ["--identity-home", T, "id", "team", "add-member", "--team", admitArgs.team, "--namespace", admitArgs.namespace, "--did", admitArgs.did, "--name", admitArgs.name, "--local", "--registry", admitArgs.registry_url, "--expected-binding-file", f, "--json"],
      });
    }
    if (!admitted.ok) return admitted;
    if (hosted) rmSync(s.hosted_invitation_file, { force: true }); // it is spent

    // The Admission: admit's commitment, with its kept stdout as the owner's receipt.
    const { team_id, registry_url, member_did_key, certificate_id, certificate_sha256 } = admitted.json.admission;
    // A hand-off's Admission also names the admit intent it handed off: its receipt has no admitter's
    // record on this computer to be checked against, so the intent binds it to this attempt.
    const admission = { team_id, registry_url, member_did_key, certificate_id, certificate_sha256, owner_receipt: admitted.result, ...(handoff || founder || keyHolder ? { intent: admitted.intent } : {}) };

    const finish = keyHolder ? { limitMs: FINISH_TIMEOUT_MS } : {};

    // certificate, in the seat's home: the guarded fetch installs the admitted certificate.
    const fetchArgs = { team: binding.team.name, namespace: binding.team.namespace, certificate_id };
    const installed = effect("certificate", {
      ...finish, operation: "fetch", seat, args: fetchArgs, prior: admission, read: installedCertificate(binding, admission, alias),
      argv: (f) => ["--identity-home", seatHome, "id", "team", "fetch-cert", "--team", fetchArgs.team, "--namespace", fetchArgs.namespace, "--cert-id", certificate_id, "--expected-binding-file", f, "--json"],
    });
    if (!installed.ok) return installed;

    // connect, in the seat's home: the guarded connect to the bound team at its service
    // (docs/design/aweb-cli.md, the guarded connect row), continuing the same Admission.
    const connectArgs = { team_id: binding.team.id, api_base: binding.team.api_base };
    const connected = effect("connect", {
      ...finish, seat, args: connectArgs, prior: admission, read: doneWith(CONNECTED, { team_id: binding.team.id, aweb_url: binding.team.api_base }),
      argv: (f) => ["--identity-home", seatHome, "team", "connect", "--team", connectArgs.team_id, "--service", connectArgs.api_base, "--expected-binding-file", f, "--json"],
    });
    if (!connected.ok) return connected;
    if (program) {
      if (connected.json.agent_type === PROGRAM_LABEL) return { ok: true };
      return refuse("seat_label_refused", `the team's service gave this seat the label ${JSON.stringify(connected.json.agent_type ?? null)}, not ${JSON.stringify(PROGRAM_LABEL)}`);
    }

    const agentEnv = { AWEB_STANDING_CLIENT: s.client_path, AWEB_STANDING_IDENTITY_HOME: seatHome };
    // aweb's channel in the harness holds the seat's own stream, so the broker has nothing to
    // register: two would deliver each message twice. (AWEB_DELIVERY: never another program's session setting.)
    // Where the launch runs the stream bridge in place of Claude (bin/claude-stream.mjs, as a launch
    // configuration's executable), the bridge holds that stream: Claude gets no channel, so the
    // launcher waits for no development-channel prompt.
    if (harness === "claude" && isStreamBridge(env.OATS_HARNESS_EXECUTABLE)) return { ok: true, env: { ...agentEnv, AWEB_DELIVERY: "stream" } };
    if (channel) return { ok: true, env: { ...agentEnv, ...channel.env, AWEB_DELIVERY: "channel" }, launch: { [harness]: channel.launch } };

    // wake: W names the instance home, the seat as its primary and receiving identity, and the
    // bound delivery; the guarded register registers it with the standing wake broker
    // (docs/design/aweb-cli.md, the guarded wake row), continuing the same Admission.
    const { delivery } = binding.team;
    const registration = JSON.stringify({ home: binding.instance_home, identity_home: seatHome, delivery: delivery.mode, runtime_delivery: delivery.runtime_owner, primary_identity_home: delivery.primary_identity_home }, null, 2) + "\n";
    const W = writeDurable(refs.dir, "10-registration.json", registration);
    const registered = effect("wake", {
      ...finish, seat, args: { registration_file: { path: W, sha256: sha256(registration) } }, prior: admission,
      read: doneWith(REGISTERED, { home: binding.instance_home, identity_home: seatHome, team_id: binding.team.id, delivery: delivery.mode, runtime_delivery: delivery.runtime_owner }),
      argv: (f) => ["wake", "register", "--registration-json", W, "--expected-binding-file", f, "--json"],
    });
    if (!registered.ok) return registered;
    return { ok: true, env: agentEnv };
  } catch (e) {
    if (e instanceof UnsafeArtifacts) return refuse("seat_artifacts_unsafe", e.message);
    throw e;
  }
}

import "../scripts/test-file-tmpdir.mjs";
// aweb.messaging's spawn: every read the seat binding needs, through the pinned client; then each
// effect the native client guards, in r4 §4's order, after its own check: create; the check before
// issuance; invite, request, receive, approve and import; the check before admission. Each effect
// is published intended with its attempt and intent before it runs, and done only on its own
// answer. Then admit, the team key's guarded admission of the seat; the check before activation;
// the certificate step, the seat's guarded fetch of its admitted certificate; connect, the seat's
// guarded connect to the bound service; and wake, the guarded registration of the seat with the
// standing wake broker for the bound delivery. Then the start is complete (seat-binding r4 §4-§5;
// coordinator 436325e1, d72207a9, cdab20dc; Egress cac53e98, a575c25e, 00adebcd, 2b8c7d42). A start
// that stops after an effect leaves the seat partial: its steps stay in the receipt, and retire
// keeps the home.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, lstatSync, renameSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { admissionSettings } from "../lib/seat-settings.mjs";
import { ACCEPT_TIMEOUT_MS, AFTER_RUN_MS, FINISH_TIMEOUT_MS, KEY_HOLDER_TIMEOUT_MS, EFFECT_TIMEOUT_MS, HOOK_BUDGET_MS, ANSWER_POLL_MS, INVITE_EXPIRES_SECONDS, NATIVE_TIMEOUT_MS, PENDING_RETRY_MS, startSeat } from "../oats-package/capabilities/aweb-messaging/lib/seat-start.mjs";

const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const MACHINE_KEY = "did:key:z6MkMachine";
const SEAT_KEY = "did:key:z6MkSeat";
// The chain the seat's import installs in its home: public bytes a hand-off carries to the admitter.
const SEAT_CHAIN = "{\"certificates\":[\"seat\",\"machine\",\"person\"]}";
const REQUEST_BYTES = '{"request":"signed by the seat"}\n';
const RESPONSE_BODY = '{"certificate":"signed by the machine","request_id":"req-1"}';
const EFFECT_STEPS = ["create", "invite", "request", "receive", "approve", "import", "admit", "certificate", "connect", "wake"];
// A step's effect operation, where it is not the step's own name.
const OPERATION = { certificate: "fetch" };
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function world(t, { hosted = false, handoff = false, founder = false, keyHolder = false, personRead = false, organisationFounder = false, ownerAct = false } = {}) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "aweb-seat-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, "agents", "dev", "instances", "dev-1");
  mkdirSync(home, { recursive: true });
  writeFileSync(join(home, "instance.json"), JSON.stringify({ resolutionRevision: "rev-7" }));
  const file = (name, text) => { const p = join(root, name); writeFileSync(p, text); return { path: p, sha256: sha(text) }; };
  const client = file("aweb", "#!/bin/sh\n");
  const enrollment = file("enrollment.json", "{}\n");
  const membership = file("membership.json", "{\"m\":1}\n");
  const settings = {
    enrollment_identity_home: join(root, "machine"), enrollment_id: "did:aw:machine", enrollment_domain: "acme.com",
    enrollment_registry_url: "https://registry.acme.com", enrollment_person: "did:aw:person",
    enrollment_result: enrollment.path, enrollment_result_sha256: enrollment.sha256,
    client_path: client.path, client_sha256: client.sha256,
    team_reader_home: join(root, "reader"), team_admission_home: join(root, "owner"),
    membership_handback: membership.path, membership_handback_sha256: membership.sha256,
  };
  // A hosted team admits through the service: the invitation file in place of the owner's home.
  if (hosted) {
    delete settings.team_admission_home;
    settings.hosted_invitation_file = join(root, "invitation");
  }
  // A start a machine runs on its owner's act, with nobody signed in: the act's file.
  if (ownerAct) settings.owner_act_file = join(root, "act.json");
  // A team whose key is held elsewhere admits by hand-off: a private directory in place of the owner's home.
  if (handoff) {
    delete settings.team_admission_home;
    settings.team_admission_handoff = join(root, "handoff");
    mkdirSync(settings.team_admission_handoff, { mode: 0o700 });
  }
  // A team whose key this operator's founder home holds admits from it.
  if (founder) {
    delete settings.team_admission_home;
    settings.team_founder_home = join(root, "founder");
  }
  // A colleague's machine asks the key holder on the founder's computer.
  if (keyHolder) {
    delete settings.team_admission_home;
    settings.team_key_holder = true;
  }
  if (organisationFounder) {
    delete settings.team_admission_home;
    Object.assign(settings, admissionSettings({ founder_home: join(root, "founder") }, root));
  }
  // With no reader home, the bound person reads the team.
  if (personRead) delete settings.team_reader_home;
  const origins = Object.fromEntries(Object.keys(settings).map((k) => [`/${k}`, { kind: "host", at: "oats-local.yaml" }]));
  const env = {
    OATS_INSTANCE: "dev-1", OATS_INSTANCE_HOME: home, OATS_SOUL_ID: "acme/dev", OATS_DEFAULT_TEAM_ID: "crew:acme.com",
    OATS_SETTINGS: JSON.stringify(settings), OATS_SETTINGS_ORIGINS: JSON.stringify(origins),
  };
  const calls = [], frames = [];
  const answers = {
    "show-server": { status: 0, json: { status: "ok", team_id: "crew:acme.com", server_url: "https://app.acme.com/api", registry_url: "https://registry.acme.com", team_did_key: "did:key:z6MkTeam" } },
    resolve: (f) => ({ status: 0, json: { surface: f.surface, mode: "resolve", binding: { ...f.expected, issuer: { ...f.expected.issuer, did_key: MACHINE_KEY } }, machine: {}, team: {} } }),
    before_create: (f) => ({ status: 0, json: { surface: f.surface, mode: "check", stage: "before_create", binding_id: f.binding.binding_id, seat_home: "fresh" } }),
    create: (f, bytes) => ({ status: 0, json: { surface: f.surface, mode: "effect", operation: "create", binding_id: f.binding.binding_id, attempt_key: f.call.attempt_key, intent_sha256: sha(bytes), status: "created", seat: { did_key: SEAT_KEY } } }),
    invite: (f, bytes) => stamped(f, bytes, { invitation_id: "inv-1", kind: "agent" }),
    // The native request publishes Q itself, before it answers.
    request: (f, bytes) => { writeFileSync(f.call.arguments.out, REQUEST_BYTES, { flag: "wx", mode: 0o600 }); return stamped(f, bytes, { request_id: "req-1" }); },
    receive: (f, bytes) => stamped(f, bytes, { request_id: "req-1" }),
    approve: () => ({ status: 0, json: JSON.parse(RESPONSE_BODY), stdout: `${RESPONSE_BODY}\n` }),
    // The native import installs the seat's chain in its home, as id-chain.json.
    import: (f, bytes) => {
      mkdirSync(f.binding.seat_home, { recursive: true });
      writeFileSync(join(f.binding.seat_home, "id-chain.json"), SEAT_CHAIN, { mode: 0o600 });
      return stamped(f, bytes, { identity: SEAT_KEY });
    },
    // The guarded admission prints one closed JSON line; its exact bytes are the owner's receipt.
    admit: (f, bytes) => printed({
      surface: f.surface, mode: "effect", operation: "admit", binding_id: f.binding.binding_id, attempt_key: f.call.attempt_key, intent_sha256: sha(bytes), status: "admitted",
      admission: { team_id: f.binding.team.id, registry_url: f.binding.team.registry_url, member_did_key: f.seat.did_key, certificate_id: "cert-1", certificate_sha256: "c".repeat(64) },
      registration: "current",
    }),
  };
  // The hosted accept prints one closed JSON line, the same as the controller's admission.
  answers.accept = (f, bytes) => printed({ ...answers.admit(f, bytes).json, operation: "accept" });
  // The mint writes the invitation to its new file, at 0600.
  answers["invite-agent"] = (argv) => { writeFileSync(argv[argv.indexOf("--out") + 1], "aw_inv_v1_token\n", { flag: "wx", mode: 0o600 }); return printed({ status: "invited" }); };
  answers.fetch = (f, bytes) => stamped(f, bytes, { team_id: f.binding.team.id, alias: "dev-1", certificate_id: f.call.arguments.certificate_id, cert_path: "/seat/team-certs/crew.pem" }, "installed");
  answers.connect = (f, bytes) => stamped(f, bytes, { team_id: f.call.arguments.team_id, alias: "dev-1", aweb_url: f.call.arguments.api_base, workspace_id: "ws-1" }, "connected");
  answers.wake = (f, bytes) => stamped(f, bytes, { home: f.binding.instance_home, identity_home: f.binding.seat_home, team_id: f.binding.team.id, delivery: "session", runtime_delivery: "external-session" }, "registered");
  const printed = (json) => ({ status: 0, json, stdout: `${JSON.stringify(json)}\n` });
  const stamped = (f, bytes, fields, status = "done") => ({ status: 0, json: { ...fields, binding_id: f.binding.binding_id, attempt_key: f.call.attempt_key, intent_sha256: sha(bytes), status } });
  const timeouts = [];
  const run = (argv, options = {}) => {
    calls.push(argv);
    timeouts.push(options.timeoutMs);
    if (argv.includes("show-server")) return answers["show-server"];
    if (argv.includes("invite-agent")) return answers["invite-agent"](argv);
    const i = argv.indexOf("--expected-binding-file");
    if (i >= 0) {
      const bytes = readFileSync(argv[i + 1]);
      const f = JSON.parse(bytes);
      if (f.mode === "effect") return answers[f.call.operation](f, bytes);
      return answers[f.mode === "resolve" ? "resolve" : f.stage](f);
    }
    throw new Error(`unexpected call ${argv.join(" ")}`);
  };
  const publish = (receipt) => frames.push(structuredClone(receipt));
  return { root, home, settings, env, calls, timeouts, frames, answers, printed, run, publish, client };
}

const subcommand = (argv) => { const at = argv.findIndex((a) => ["id", "team", "wake"].includes(a)); return argv.slice(at, at + 3).join(" "); };
const ORDER = ["id team show-server", "id seat-binding preflight", "id seat-binding preflight", "id create --local", "id child invite", "id parent request", "id child receive", "id child approve", "id parent import", "id team add-member", "id team fetch-cert", "team connect --team", "wake register --registration-json"];
// A start that ran every step: the answer has nothing to report.
const completed = (answer, what = "the start completes") => assert.equal(answer.ok, true, `${what}: ${answer.message}`);

test("the reads pass, frame 1 binds the seat, each guarded effect runs in order for its published attempt, and the start completes", (t) => {
  const w = world(t);
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  completed(answer);

  assert.deepEqual(w.calls.map(subcommand), ORDER);
  for (const argv of w.calls) assert.equal(argv[0], w.client.path, "every call runs the pinned client");
  assert.deepEqual(w.calls[0], [w.client.path, "--identity-home", w.settings.team_reader_home, "id", "team", "show-server", "--team", "crew", "--namespace", "acme.com", "--json"]);

  const { binding, steps } = w.frames[0];
  for (const s of Object.values(steps)) assert.deepEqual(s, { state: "unstarted" });
  assert.equal(binding.issuer.did_key, MACHINE_KEY);
  assert.equal(binding.team.api_base, "https://app.acme.com/api", "server_url carried verbatim");
  assert.equal(binding.team.service_origin, "https://app.acme.com");
  assert.equal(binding.team.registry_url, "https://registry.acme.com");
  assert.equal(binding.team.admission_home, w.settings.team_admission_home);
  assert.ok(!("admission" in binding.team), "a controller's binding names no admission route");
  assert.deepEqual(binding.team.delivery, { mode: "session", runtime_owner: "external-session", primary_identity_home: binding.seat_home });
  assert.deepEqual(binding.soul, { id: "acme/dev", resolution_revision: "rev-7" });
  assert.equal(binding.instance_home, w.home);
  assert.equal(binding.person, "did:aw:person");

  const dir = join(w.home, ".aweb-seat-binding-v1");
  assert.equal(lstatSync(dir).mode & 0o777, 0o700);
  const membership = { path: w.settings.membership_handback, sha256: w.settings.membership_handback_sha256 };
  const surface = { name: "standing-seat-binding", version: 1 };
  const check = JSON.parse(readFileSync(join(dir, "binding-before_create.json"), "utf8"));
  assert.deepEqual(check.binding, binding);
  assert.deepEqual(check.membership, membership);
  assert.equal(lstatSync(join(dir, "binding-before_create.json")).mode & 0o777, 0o600);

  // Each effect's input is its step's intent file, whose exact bytes are the attempt's intent, with
  // a fresh attempt key of its own.
  const effects = {};
  EFFECT_STEPS.forEach((step, i) => {
    const path = join(dir, `${String(i + 1).padStart(2, "0")}-intent.json`);
    const bytes = readFileSync(path);
    effects[step] = { path, bytes, json: JSON.parse(bytes), ref: { path, sha256: sha(bytes) } };
    assert.equal(lstatSync(path).mode & 0o777, 0o600, step);
    const e = effects[step].json;
    assert.deepEqual(Object.keys(e), ["surface", "mode", "binding", "seat", "call", "prior", "membership"], step);
    assert.deepEqual(e.surface, surface, step);
    assert.equal(e.mode, "effect", step);
    assert.deepEqual(e.binding, binding, step);
    assert.deepEqual(Object.keys(e.call), ["operation", "attempt_key", "arguments"], step);
    assert.equal(e.call.operation, OPERATION[step] ?? step, step);
    assert.match(e.call.attempt_key, UUID_RE, step);
    assert.notEqual(e.call.attempt_key, binding.binding_id, step);
  });
  const keys = EFFECT_STEPS.map((step) => effects[step].json.call.attempt_key);
  assert.equal(new Set(keys).size, keys.length, "each effect has its own attempt");

  const results = {};
  EFFECT_STEPS.forEach((step, i) => {
    const path = join(dir, `${String(i + 1).padStart(2, "0")}-result.json`);
    results[step] = { path, bytes: readFileSync(path) };
    results[step].ref = { path, sha256: sha(results[step].bytes) };
  });

  // create
  assert.equal(effects.create.json.seat, null);
  assert.equal(effects.create.json.prior, null);
  assert.deepEqual(effects.create.json.membership, membership);
  assert.deepEqual(effects.create.json.call.arguments, {});
  assert.deepEqual(w.calls[3], [w.client.path, "--identity-home", binding.seat_home, "id", "create", "--local", "--expected-binding-file", effects.create.path, "--json"]);
  assert.deepEqual(JSON.parse(results.create.bytes).seat, { did_key: SEAT_KEY });

  // Every effect after create names the seat by the key create answered.
  for (const step of EFFECT_STEPS.slice(1)) assert.deepEqual(effects[step].json.seat, { did_key: SEAT_KEY }, step);

  // invite, from the machine's home, with its flags the effect's arguments.
  const recipient = `seat ${binding.binding_id}`;
  assert.deepEqual(effects.invite.json.call.arguments, { kind: "agent", recipient, expires_seconds: INVITE_EXPIRES_SECONDS });
  assert.equal(effects.invite.json.prior, null);
  assert.deepEqual(effects.invite.json.membership, membership);
  assert.deepEqual(w.calls[4], [w.client.path, "--identity-home", w.settings.enrollment_identity_home, "id", "child", "invite", "--kind", "agent", "--recipient", recipient, "--expires", `${INVITE_EXPIRES_SECONDS}s`, "--expected-binding-file", effects.invite.path, "--json"]);

  // request, from the seat's home, to the machine, for the invitation invite answered; Q is the
  // fixed request file, which the native request publishes.
  const q = join(dir, "03-request.json");
  assert.deepEqual(effects.request.json.call.arguments, { domain: "acme.com", invitation_id: "inv-1", parent: "did:aw:machine", out: q });
  assert.equal(effects.request.json.prior, null);
  assert.equal(effects.request.json.membership, null);
  assert.deepEqual(w.calls[5], [w.client.path, "--identity-home", binding.seat_home, "id", "parent", "request", "--domain", "acme.com", "--parent", "did:aw:machine", "--invitation-id", "inv-1", "--out", q, "--expected-binding-file", effects.request.path, "--json"]);
  const requestFile = { path: q, sha256: sha(REQUEST_BYTES) };
  const prior = { request_id: "req-1", request_file: requestFile };

  // receive, in the machine's home, of that request file at its digest.
  assert.deepEqual(effects.receive.json.call.arguments, { request_file: requestFile });
  assert.deepEqual(effects.receive.json.prior, prior);
  assert.equal(effects.receive.json.membership, null);
  assert.deepEqual(w.calls[6], [w.client.path, "--identity-home", w.settings.enrollment_identity_home, "id", "child", "receive", q, "--expected-binding-file", effects.receive.path, "--json"]);

  // approve: its answer is the response body and one LF; the body alone is the response file.
  assert.deepEqual(effects.approve.json.call.arguments, { request_id: "req-1", out: "-" });
  assert.deepEqual(effects.approve.json.prior, prior);
  assert.deepEqual(effects.approve.json.membership, membership);
  assert.deepEqual(w.calls[7], [w.client.path, "--identity-home", w.settings.enrollment_identity_home, "id", "child", "approve", "req-1", "--out", "-", "--expected-binding-file", effects.approve.path, "--json"]);
  assert.equal(results.approve.bytes.toString(), RESPONSE_BODY);

  // import, in the seat's home, of that response at its digest.
  assert.deepEqual(effects.import.json.call.arguments, { response_file: results.approve.ref, domain: "acme.com", registry_url: "https://registry.acme.com" });
  assert.deepEqual(effects.import.json.prior, prior);
  assert.equal(effects.import.json.membership, null);
  assert.deepEqual(w.calls[8], [w.client.path, "--identity-home", binding.seat_home, "id", "parent", "import", results.approve.path, "--domain", "acme.com", "--registry", "https://registry.acme.com", "--expected-binding-file", effects.import.path, "--json"]);

  // admit, in the team key's home, of the issued seat to the bound team under the instance's name;
  // its exact stdout is kept as the owner's receipt.
  assert.deepEqual(effects.admit.json.call.arguments, { team: "crew", namespace: "acme.com", did: SEAT_KEY, name: "dev-1", registry_url: "https://registry.acme.com" });
  assert.equal(effects.admit.json.prior, null);
  assert.deepEqual(effects.admit.json.membership, membership);
  assert.deepEqual(w.calls[9], [w.client.path, "--identity-home", w.settings.team_admission_home, "id", "team", "add-member", "--team", "crew", "--namespace", "acme.com", "--did", SEAT_KEY, "--name", "dev-1", "--local", "--registry", "https://registry.acme.com", "--expected-binding-file", effects.admit.path, "--json"]);
  const admitted = JSON.parse(results.admit.bytes);
  assert.equal(results.admit.bytes.toString(), `${JSON.stringify(admitted)}\n`, "the admission's stdout, byte for byte");
  assert.equal(admitted.admission.member_did_key, SEAT_KEY);

  // The Admission is admit's answer's commitment with its kept stdout as the owner's receipt.
  const Admission = { ...admitted.admission, owner_receipt: results.admit.ref };
  assert.deepEqual(Object.keys(Admission), ["team_id", "registry_url", "member_did_key", "certificate_id", "certificate_sha256", "owner_receipt"]);

  // certificate: the seat, in its own home, fetches and installs the admitted certificate.
  assert.deepEqual(effects.certificate.json.call.arguments, { team: "crew", namespace: "acme.com", certificate_id: "cert-1" });
  assert.deepEqual(effects.certificate.json.prior, Admission);
  assert.equal(effects.certificate.json.membership, null);
  assert.deepEqual(w.calls[10], [w.client.path, "--identity-home", binding.seat_home, "id", "team", "fetch-cert", "--team", "crew", "--namespace", "acme.com", "--cert-id", "cert-1", "--expected-binding-file", effects.certificate.path, "--json"]);
  assert.equal(JSON.parse(results.certificate.bytes).status, "installed");

  // connect: the seat, in its own home, connects to the bound team at the bound service, continuing
  // the same Admission.
  assert.deepEqual(effects.connect.json.call.arguments, { team_id: "crew:acme.com", api_base: "https://app.acme.com/api" });
  assert.deepEqual(effects.connect.json.prior, Admission);
  assert.equal(effects.connect.json.membership, null);
  assert.deepEqual(w.calls[11], [w.client.path, "--identity-home", binding.seat_home, "team", "connect", "--team", "crew:acme.com", "--service", "https://app.acme.com/api", "--expected-binding-file", effects.connect.path, "--json"]);
  assert.equal(JSON.parse(results.connect.bytes).status, "connected");

  // wake: the registration file names the instance home, the seat as the primary and receiving
  // identity, and the bound delivery; the guarded register registers it, continuing the Admission.
  const W = join(dir, "10-registration.json");
  const registration = readFileSync(W);
  assert.deepEqual(JSON.parse(registration), { home: w.home, identity_home: binding.seat_home, delivery: "session", runtime_delivery: "external-session", primary_identity_home: binding.seat_home });
  assert.equal(lstatSync(W).mode & 0o777, 0o600);
  assert.deepEqual(effects.wake.json.call.arguments, { registration_file: { path: W, sha256: sha(registration) } });
  assert.deepEqual(effects.wake.json.prior, Admission);
  assert.equal(effects.wake.json.membership, null);
  assert.deepEqual(w.calls[12], [w.client.path, "wake", "register", "--registration-json", W, "--expected-binding-file", effects.wake.path, "--json"]);
  assert.equal(JSON.parse(results.wake.bytes).status, "registered");

  // Limits: each effect its own, each read the usual.
  w.timeouts.forEach((limit, i) => assert.equal(limit, i >= 3 ? EFFECT_TIMEOUT_MS : NATIVE_TIMEOUT_MS, ORDER[i]));
  assert.ok(EFFECT_TIMEOUT_MS > 60_000, "past the create's own 60-second check deadline");

  // Frames: the binding, then each effect intended and then done, in order, nothing else moving.
  assert.equal(w.frames.length, 1 + 2 * EFFECT_STEPS.length);
  EFFECT_STEPS.forEach((step, i) => {
    const attempt_key = effects[step].json.call.attempt_key;
    const intended = w.frames[1 + 2 * i], done = w.frames[2 + 2 * i];
    assert.deepEqual(intended.binding, binding);
    assert.deepEqual(intended.steps[step], { state: "intended", attempt_key, intent: effects[step].ref }, step);
    assert.deepEqual(done.steps[step], { state: "done", attempt_key, intent: effects[step].ref, result: results[step].ref }, step);
    for (const [other, state] of Object.entries(done.steps)) {
      const n = EFFECT_STEPS.indexOf(other);
      if (n < 0 || n > i) assert.deepEqual(state, { state: "unstarted" }, `${other} after ${step}`);
    }
  });
});

test("a refused create keeps its step intended: no done frame, no check before issuance", (t) => {
  const w = world(t);
  w.answers.create = () => ({ status: 2, json: { error: { code: "seat_binding_mismatch", message: "the seat home is not fresh" } } });
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_binding_mismatch");
  assert.match(answer.message, /the seat home is not fresh/);
  assert.match(answer.message, /create stays intended/);
  assert.equal(w.frames.length, 2);
  assert.equal(w.frames[1].steps.create.state, "intended");
  assert.deepEqual(w.calls.map(subcommand).slice(3), ["id create --local"]);
  assert.ok(!existsSync(join(w.home, ".aweb-seat-binding-v1", "01-result.json")));
});

test("a create whose outcome is unknown is neither done nor refused: its step stays intended", (t) => {
  for (const unknown of [{ status: -1, json: null }, { status: 0, json: null }, { status: 70, json: { surface: {} } }]) {
    const w = world(t);
    w.answers.create = () => unknown;
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
    assert.equal(answer.code, "seat_native_unreadable", JSON.stringify(unknown));
    assert.match(answer.message, /create stays intended/);
    assert.equal(w.frames.length, 2);
    assert.equal(w.frames[1].steps.create.state, "intended");
    assert.equal(w.calls.length, 4, "nothing runs after it");
  }
});

test("a create answer for another attempt, intent, binding or operation, or with no seat key, is not taken as done", (t) => {
  const changes = {
    attempt_key: (j) => ({ ...j, attempt_key: "00000000-0000-4000-8000-000000000000" }),
    intent_sha256: (j) => ({ ...j, intent_sha256: "0".repeat(64) }),
    binding_id: (j) => ({ ...j, binding_id: "00000000-0000-4000-8000-000000000000" }),
    operation: (j) => ({ ...j, operation: "invite" }),
    mode: (j) => ({ ...j, mode: "check" }),
    surface: (j) => ({ ...j, surface: { name: "standing-seat-binding", version: 2 } }),
    status: (j) => ({ ...j, status: "pending" }),
    seat: (j) => ({ ...j, seat: { did_key: "did:aw:not-a-key" } }),
  };
  for (const [what, change] of Object.entries(changes)) {
    const w = world(t);
    const real = w.answers.create;
    w.answers.create = (f, bytes) => { const a = real(f, bytes); return { ...a, json: change(a.json) }; };
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
    assert.equal(answer.code, "seat_native_unreadable", what);
    assert.match(answer.message, /create stays intended/, what);
    assert.equal(w.frames.length, 2, what);
    assert.equal(w.calls.length, 4, what);
  }
});

test("a resumed or already-made create of this attempt is done", (t) => {
  for (const status of ["resumed", "already_exists"]) {
    const w = world(t);
    const real = w.answers.create;
    w.answers.create = (f, bytes) => { const a = real(f, bytes); return { ...a, json: { ...a.json, status } }; };
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
    completed(answer, status);
    assert.equal(w.frames[2].steps.create.state, "done", status);
  }
});

test("a refused or unknown effect after create keeps its step intended, the steps before it done, and runs nothing after it", (t) => {
  const endings = { refused: { status: 2, json: { error: { code: "seat_binding_mismatch", message: "another attempt holds it" } } }, unknown: { status: -1, json: null, stdout: "" } };
  for (const [i, step] of EFFECT_STEPS.entries()) {
    if (step === "create") continue;
    for (const [how, ending] of Object.entries(endings)) {
      const w = world(t);
      w.answers[OPERATION[step] ?? step] = () => ending;
      const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
      const what = `${step} ${how}`;
      assert.equal(answer.code, how === "refused" ? "seat_binding_mismatch" : "seat_native_unreadable", what);
      assert.match(answer.message, new RegExp(`${step} stays intended`), what);
      const last = w.frames.at(-1);
      assert.equal(last.steps[step].state, "intended", what);
      for (const before of EFFECT_STEPS.slice(0, i)) assert.equal(last.steps[before].state, "done", `${what}: ${before}`);
      assert.equal(subcommand(w.calls.at(-1)), { invite: "id child invite", request: "id parent request", receive: "id child receive", approve: "id child approve", import: "id parent import", admit: "id team add-member", certificate: "id team fetch-cert", connect: "team connect --team", wake: "wake register --registration-json" }[step], `${what}: nothing runs after it`);
      assert.ok(!existsSync(join(w.home, ".aweb-seat-binding-v1", `${String(i + 1).padStart(2, "0")}-result.json`)), `${what}: no result`);
    }
  }
});

test("an issuance answer for another attempt, intent or binding, or with another status, is not taken as done", (t) => {
  const changes = {
    attempt_key: (j) => ({ ...j, attempt_key: "00000000-0000-4000-8000-000000000000" }),
    intent_sha256: (j) => ({ ...j, intent_sha256: "0".repeat(64) }),
    binding_id: (j) => ({ ...j, binding_id: "00000000-0000-4000-8000-000000000000" }),
    status: (j) => ({ ...j, status: "pending" }),
  };
  for (const step of ["invite", "request", "receive", "import"]) {
    for (const [what, change] of Object.entries(changes)) {
      const w = world(t);
      const real = w.answers[step];
      w.answers[step] = (f, bytes) => { const a = real(f, bytes); return { ...a, json: change(a.json) }; };
      const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
      assert.equal(answer.code, "seat_native_unreadable", `${step} ${what}`);
      assert.match(answer.message, new RegExp(`${step} stays intended`), `${step} ${what}`);
      assert.equal(w.frames.at(-1).steps[step].state, "intended", `${step} ${what}`);
    }
  }
});

test("a replayed issuance answer of this attempt is done", (t) => {
  const w = world(t);
  for (const step of ["invite", "request", "receive", "import"]) {
    const real = w.answers[step];
    w.answers[step] = (f, bytes) => { const a = real(f, bytes); return { ...a, json: { ...a.json, status: "replayed" } }; };
  }
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  completed(answer);
  for (const step of EFFECT_STEPS) assert.equal(w.frames.at(-1).steps[step].state, "done", step);
});

test("approve is done only on a response body and exactly one LF", (t) => {
  for (const stdout of [RESPONSE_BODY, `${RESPONSE_BODY}\n\n`, "\n", ""]) {
    const w = world(t);
    w.answers.approve = () => ({ status: 0, json: null, stdout });
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
    assert.equal(answer.code, "seat_native_unreadable", JSON.stringify(stdout));
    assert.match(answer.message, /approve stays intended/, JSON.stringify(stdout));
    assert.equal(w.frames.at(-1).steps.approve.state, "intended", JSON.stringify(stdout));
  }
});

test("a request whose answer is done but whose request file is not there is not done", (t) => {
  const w = world(t);
  const real = w.answers.request;
  w.answers.request = (f, bytes) => { const a = real(f, bytes); rmSync(f.call.arguments.out); return a; };
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_native_unreadable");
  assert.match(answer.message, /request stays intended/);
  assert.equal(w.frames.at(-1).steps.request.state, "intended");
});

test("an admission of this attempt that is admitted, recovered or already admitted, and current, is done", (t) => {
  for (const status of ["admitted", "recovered", "already_admitted"]) {
    const w = world(t);
    const real = w.answers.admit;
    w.answers.admit = (f, bytes) => w.printed({ ...real(f, bytes).json, status });
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
    completed(answer, status);
    assert.equal(w.frames.at(-1).steps.admit.state, "done", status);
  }
});

test("a pending admission keeps admit intended, for the same intent next: nothing is kept and nothing runs after it", (t) => {
  const w = world(t);
  const real = w.answers.admit;
  w.answers.admit = (f, bytes) => w.printed({ ...real(f, bytes).json, status: "pending", registration: "unknown" });
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_admission_pending");
  assert.match(answer.message, /admit stays intended/);
  assert.equal(w.frames.at(-1).steps.admit.state, "intended");
  assert.equal(w.calls.length, ORDER.indexOf("id team add-member") + 1);
  assert.ok(!existsSync(join(w.home, ".aweb-seat-binding-v1", "07-result.json")));
});

test("an admission that is not current stops for the operator, with admit intended", (t) => {
  for (const registration of ["revoked", "stale_key", "invalid"]) {
    const w = world(t);
    const real = w.answers.admit;
    w.answers.admit = (f, bytes) => w.printed({ ...real(f, bytes).json, status: "not_current", registration });
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
    assert.equal(answer.code, "seat_admission_not_current", registration);
    assert.match(answer.message, new RegExp(registration), registration);
    assert.match(answer.message, /admit stays intended/, registration);
    assert.equal(w.frames.at(-1).steps.admit.state, "intended", registration);
    assert.ok(!existsSync(join(w.home, ".aweb-seat-binding-v1", "07-result.json")), registration);
  }
});

test("an admission answer for another attempt, intent, binding, operation, team, registry or seat, or not current, is not taken as done", (t) => {
  const changes = {
    attempt_key: (j) => ({ ...j, attempt_key: "00000000-0000-4000-8000-000000000000" }),
    intent_sha256: (j) => ({ ...j, intent_sha256: "0".repeat(64) }),
    binding_id: (j) => ({ ...j, binding_id: "00000000-0000-4000-8000-000000000000" }),
    operation: (j) => ({ ...j, operation: "create" }),
    mode: (j) => ({ ...j, mode: "check" }),
    surface: (j) => ({ ...j, surface: { name: "standing-seat-binding", version: 2 } }),
    team_id: (j) => ({ ...j, admission: { ...j.admission, team_id: "other:acme.com" } }),
    registry_url: (j) => ({ ...j, admission: { ...j.admission, registry_url: "https://registry.other.com" } }),
    member_did_key: (j) => ({ ...j, admission: { ...j.admission, member_did_key: "did:key:z6MkOther" } }),
    no_admission: (j) => ({ ...j, admission: null }),
    registration: (j) => ({ ...j, registration: "unknown" }),
    status: (j) => ({ ...j, status: "done" }),
  };
  for (const [what, change] of Object.entries(changes)) {
    const w = world(t);
    const real = w.answers.admit;
    w.answers.admit = (f, bytes) => w.printed(change(real(f, bytes).json));
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
    assert.equal(answer.code, "seat_native_unreadable", what);
    assert.match(answer.message, /admit stays intended/, what);
    assert.equal(w.frames.at(-1).steps.admit.state, "intended", what);
  }
});

test("an admission with no stdout to keep as the owner's receipt is not done", (t) => {
  const w = world(t);
  const real = w.answers.admit;
  w.answers.admit = (f, bytes) => ({ ...real(f, bytes), stdout: "" });
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_native_unreadable");
  assert.match(answer.message, /no stdout to keep as the owner's receipt/);
  assert.equal(w.frames.at(-1).steps.admit.state, "intended");
});

test("a fetch of this attempt that is already installed is done", (t) => {
  const w = world(t);
  const real = w.answers.fetch;
  w.answers.fetch = (f, bytes) => { const a = real(f, bytes); return { ...a, json: { ...a.json, status: "already_installed" } }; };
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  completed(answer);
  assert.equal(w.frames.at(-1).steps.certificate.state, "done");
});

test("a connect answer for another attempt, intent, binding, team or service, or not connected, is not taken as done", (t) => {
  const changes = {
    attempt_key: (j) => ({ ...j, attempt_key: "00000000-0000-4000-8000-000000000000" }),
    intent_sha256: (j) => ({ ...j, intent_sha256: "0".repeat(64) }),
    binding_id: (j) => ({ ...j, binding_id: "00000000-0000-4000-8000-000000000000" }),
    team_id: (j) => ({ ...j, team_id: "other:acme.com" }),
    aweb_url: (j) => ({ ...j, aweb_url: "https://other.acme.com/api" }),
    status: (j) => ({ ...j, status: "done" }),
  };
  for (const [what, change] of Object.entries(changes)) {
    const w = world(t);
    const real = w.answers.connect;
    w.answers.connect = (f, bytes) => { const a = real(f, bytes); return { ...a, json: change(a.json) }; };
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
    assert.equal(answer.code, "seat_native_unreadable", what);
    assert.match(answer.message, /connect stays intended/, what);
    assert.equal(w.frames.at(-1).steps.connect.state, "intended", what);
    assert.ok(!w.calls.some((a) => a.includes("wake")), `${what}: wake is not run`);
  }
});

test("a refused connect keeps its step intended, and wake is not run", (t) => {
  const w = world(t);
  w.answers.connect = () => ({ status: 2, json: { error: { code: "seat_binding_mismatch", message: "the seat is selected for another team" } } });
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_binding_mismatch");
  assert.match(answer.message, /connect stays intended/);
  assert.equal(w.frames.at(-1).steps.connect.state, "intended");
  assert.equal(w.frames.at(-1).steps.certificate.state, "done");
  assert.ok(!w.calls.some((a) => a.includes("wake")), "wake is not run");
});

test("a wake registration of this attempt that is already registered is done", (t) => {
  const w = world(t);
  const real = w.answers.wake;
  w.answers.wake = (f, bytes) => { const a = real(f, bytes); return { ...a, json: { ...a.json, status: "already_registered" } }; };
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  completed(answer);
  assert.equal(w.frames.at(-1).steps.wake.state, "done");
});

test("a wake answer for another attempt, intent, binding, home, seat, team or delivery, or not registered, is not taken as done", (t) => {
  const changes = {
    attempt_key: (j) => ({ ...j, attempt_key: "00000000-0000-4000-8000-000000000000" }),
    intent_sha256: (j) => ({ ...j, intent_sha256: "0".repeat(64) }),
    binding_id: (j) => ({ ...j, binding_id: "00000000-0000-4000-8000-000000000000" }),
    home: (j) => ({ ...j, home: "/elsewhere" }),
    identity_home: (j) => ({ ...j, identity_home: "/elsewhere/.aw" }),
    team_id: (j) => ({ ...j, team_id: "other:acme.com" }),
    delivery: (j) => ({ ...j, delivery: "native" }),
    runtime_delivery: (j) => ({ ...j, runtime_delivery: "channel" }),
    status: (j) => ({ ...j, status: "done" }),
  };
  for (const [what, change] of Object.entries(changes)) {
    const w = world(t);
    const real = w.answers.wake;
    w.answers.wake = (f, bytes) => { const a = real(f, bytes); return { ...a, json: change(a.json) }; };
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
    assert.equal(answer.code, "seat_native_unreadable", what);
    assert.match(answer.message, /wake stays intended/, what);
    assert.equal(w.frames.at(-1).steps.wake.state, "intended", what);
    assert.equal(w.frames.at(-1).steps.connect.state, "done", what);
  }
});

test("a refused wake registration keeps its step intended, with the seat connected", (t) => {
  const w = world(t);
  w.answers.wake = () => ({ status: 2, json: { error: { code: "seat_binding_mismatch", message: "instance home is registered otherwise" } } });
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_binding_mismatch");
  assert.match(answer.message, /registered otherwise; wake stays intended/);
  assert.equal(w.frames.at(-1).steps.wake.state, "intended");
  assert.equal(w.frames.at(-1).steps.connect.state, "done");
});

test("a fetch answer for another attempt, intent, binding, team, certificate or name, or with another status or no path, is not taken as done", (t) => {
  const changes = {
    attempt_key: (j) => ({ ...j, attempt_key: "00000000-0000-4000-8000-000000000000" }),
    intent_sha256: (j) => ({ ...j, intent_sha256: "0".repeat(64) }),
    binding_id: (j) => ({ ...j, binding_id: "00000000-0000-4000-8000-000000000000" }),
    team_id: (j) => ({ ...j, team_id: "other:acme.com" }),
    certificate_id: (j) => ({ ...j, certificate_id: "cert-2" }),
    alias: (j) => ({ ...j, alias: "dev-2" }),
    status: (j) => ({ ...j, status: "done" }),
    cert_path: (j) => ({ ...j, cert_path: "" }),
  };
  for (const [what, change] of Object.entries(changes)) {
    const w = world(t);
    const real = w.answers.fetch;
    w.answers.fetch = (f, bytes) => { const a = real(f, bytes); return { ...a, json: change(a.json) }; };
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
    assert.equal(answer.code, "seat_native_unreadable", what);
    assert.match(answer.message, /certificate stays intended/, what);
    assert.equal(w.frames.at(-1).steps.certificate.state, "intended", what);
  }
});

test("an instance with no name refuses before any call: the seat's name in the team is the instance's", (t) => {
  const w = world(t);
  const { OATS_INSTANCE, ...env } = w.env;
  const answer = startSeat({ env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_instance_unnamed");
  assert.deepEqual(w.calls, []);
  assert.deepEqual(w.frames, []);
});

test("a slow acknowledgement of a later intent stops the start there: that intent stays published and its effect is not run", (t) => {
  const w = world(t);
  let clock = 1_000;
  const now = () => clock;
  const publish = (receipt) => { w.publish(receipt); if (receipt.steps.approve.state === "intended") clock += HOOK_BUDGET_MS; };
  const answer = startSeat({ env: w.env, run: w.run, publish, now });
  assert.equal(answer.code, "seat_start_out_of_time");
  assert.match(answer.message, /before approve/);
  assert.equal(w.frames.at(-1).steps.approve.state, "intended");
  assert.ok(!w.calls.some((a) => a.includes("approve")), "approve is not run");
});

test("create starts only with its limit and the time after it left: otherwise the start stops before the intent, unstarted", (t) => {
  const w = world(t);
  let clock = 1_000;
  const now = () => clock;
  const run = (argv, options) => { const a = w.run(argv, options); if (w.calls.length === 3) clock += HOOK_BUDGET_MS - EFFECT_TIMEOUT_MS - AFTER_RUN_MS + 1; return a; };
  const answer = startSeat({ env: w.env, run, publish: w.publish, now });
  assert.equal(answer.code, "seat_start_out_of_time");
  assert.match(answer.message, /before create/);
  assert.match(answer.message, /no seat exists/);
  assert.equal(w.calls.length, 3, "create is not run");
  assert.equal(w.frames.length, 1);
  assert.ok(!existsSync(join(w.home, ".aweb-seat-binding-v1", "01-intent.json")), "no intent is written");
});

test("a slow acknowledgement of the intent that uses the budget stops the start: the intent stays published, intended, and create is not run", (t) => {
  const w = world(t);
  let clock = 1_000;
  const now = () => clock;
  const publish = (receipt) => { w.publish(receipt); if (receipt.steps.create.state === "intended") clock += HOOK_BUDGET_MS - EFFECT_TIMEOUT_MS - AFTER_RUN_MS + 1; };
  const answer = startSeat({ env: w.env, run: w.run, publish, now });
  assert.equal(answer.code, "seat_start_out_of_time");
  assert.match(answer.message, /intent stays published, intended/);
  assert.equal(w.calls.length, 3, "create is not run");
  assert.equal(w.frames.length, 2);
  assert.equal(w.frames[1].steps.create.state, "intended");
  assert.ok(existsSync(join(w.home, ".aweb-seat-binding-v1", "01-intent.json")), "the intent is kept");
});

test("a run with exactly its limit and the time after it left starts", (t) => {
  // create with exactly an effect's limit left runs, and so does everything after it. With a
  // millisecond less after import, admit does not.
  for (const [after, left, code, calls] of [
    [3, EFFECT_TIMEOUT_MS + AFTER_RUN_MS, undefined, ORDER.length],
    [9, EFFECT_TIMEOUT_MS + AFTER_RUN_MS - 1, "seat_start_out_of_time", ORDER.indexOf("id team add-member")],
  ]) {
    const w = world(t);
    let clock = 1_000;
    const now = () => clock;
    const run = (argv, options) => { const a = w.run(argv, options); if (w.calls.length === after) clock += HOOK_BUDGET_MS - left; return a; };
    const answer = startSeat({ env: w.env, run, publish: w.publish, now });
    assert.equal(answer.code, code, `after call ${after}`);
    assert.equal(w.calls.length, calls, `after call ${after}`);
  }
});

test("the default clock is monotonic", (t) => {
  const w = world(t);
  // A wall clock moved forward an hour mid-start changes nothing.
  const realNow = Date.now;
  let calls = 0;
  Date.now = () => realNow() + (++calls > 1 ? 3_600_000 : 0);
  t.after(() => { Date.now = realNow; });
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  completed(answer);
});

test("the hook's time is the kernel's limit for a spawn hook that publishes its receipt", () => {
  const core = readFileSync(new URL("../lib/core.mjs", import.meta.url), "utf8");
  assert.equal(HOOK_BUDGET_MS, Number(core.match(/const RECEIPT_HOOK_TIMEOUT_MS = ([0-9_]+);/)[1].replaceAll("_", "")));
});

test("incomplete settings refuse before any call or frame", (t) => {
  const w = world(t);
  const s = JSON.parse(w.env.OATS_SETTINGS); delete s.enrollment_person;
  const answer = startSeat({ env: { ...w.env, OATS_SETTINGS: JSON.stringify(s) }, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_settings_incomplete");
  assert.deepEqual(w.calls, []);
  assert.deepEqual(w.frames, []);
  assert.ok(!existsSync(join(w.home, ".aweb-seat-binding-v1")));
});

test("a client whose bytes are not the pinned digest refuses before it is run", (t) => {
  const w = world(t);
  writeFileSync(w.client.path, "#!/bin/sh\necho swapped\n");
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_client_mismatch");
  assert.deepEqual(w.calls, []);
});

test("the client's bytes are checked before every run: a change after the first call stops the next", (t) => {
  const w = world(t);
  const run = w.run;
  const changing = (argv) => {
    const answer = run(argv);
    if (w.calls.length === 1) writeFileSync(w.client.path, "#!/bin/sh\necho swapped\n");
    return answer;
  };
  const answer = startSeat({ env: w.env, run: changing, publish: w.publish });
  assert.equal(answer.code, "seat_client_mismatch");
  assert.deepEqual(w.calls.map(subcommand), ["id team show-server"]);
  assert.deepEqual(w.frames, []);
});

test("an enrollment result or membership whose bytes changed refuses before any call", (t) => {
  for (const key of ["enrollment_result", "membership_handback"]) {
    const w = world(t);
    writeFileSync(w.settings[key], "changed\n");
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
    assert.equal(answer.code, "seat_settings_mismatch", key);
    assert.match(answer.message, new RegExp(key));
    assert.deepEqual(w.calls, [], key);
  }
});

test("a soul with no mapped team refuses before any call", (t) => {
  const w = world(t);
  const { OATS_DEFAULT_TEAM_ID, ...env } = w.env;
  const answer = startSeat({ env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_team_unmapped");
  assert.deepEqual(w.calls, []);
});

test("a server record for another team refuses before the binding is written", (t) => {
  const w = world(t);
  w.answers["show-server"] = { status: 0, json: { ...w.answers["show-server"].json, team_id: "other:acme.com" } };
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_team_mismatch");
  assert.equal(w.calls.length, 1);
  assert.deepEqual(w.frames, []);
});

test("a server record the reader home cannot verify stops the start with the client's code: one call, no frame, no seat", (t) => {
  const w = world(t);
  w.answers["show-server"] = { status: 1, json: { error: { code: "team_routing_mismatch", message: "public routing for team crew:acme.com does not verify: the key act signer is not the namespace's independently established controller; ask the namespace controller to correct its key act or the team operator to republish its signed server record" } } };
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "team_routing_mismatch");
  assert.match(answer.message, /public routing for team crew:acme.com does not verify/);
  assert.equal(w.calls.length, 1);
  assert.deepEqual(w.frames, []);
});

test("a native refusal is reported with its own code, and no frame follows a refused resolve", (t) => {
  const w = world(t);
  w.answers.resolve = () => ({ status: 2, json: { error: { code: "seat_binding_mismatch", message: "machine parent is not the person" } } });
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_binding_mismatch");
  assert.match(answer.message, /machine parent is not the person/);
  assert.deepEqual(w.frames, []);
});

test("a resolve that changes any bound field other than the machine key refuses", (t) => {
  const w = world(t);
  w.answers.resolve = (f) => ({ status: 0, json: { surface: f.surface, mode: "resolve", binding: { ...f.expected, person: "did:aw:other", issuer: { ...f.expected.issuer, did_key: MACHINE_KEY } } } });
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_binding_changed");
  assert.deepEqual(w.frames, []);
});

test("a refused before_create stops after frame 1, with create still unstarted", (t) => {
  const w = world(t);
  w.answers.before_create = () => ({ status: 1, json: { error: { code: "seat_binding_unavailable", message: "registry did not answer" } } });
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_binding_unavailable");
  assert.equal(w.frames.length, 1);
  assert.deepEqual(w.frames[0].steps.create, { state: "unstarted" });
  assert.ok(!w.calls.some((a) => a.includes("create")), "create is not run");
});

test("an artifact directory that is a link refuses and writes nothing through it", (t) => {
  const w = world(t);
  const elsewhere = join(w.root, "elsewhere");
  mkdirSync(elsewhere, { mode: 0o700 });
  symlinkSync(elsewhere, join(w.home, ".aweb-seat-binding-v1"));
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_artifacts_unsafe");
  assert.match(answer.message, /is not a real directory/);
  assert.deepEqual(readdirSync(elsewhere), []);
});

// The hosted route (coordinator dc08bf04, 25d6d123): for a team whose key stays with the service,
// the seat accepts the service's invitation itself, from its own home. The start mints it as the
// person once the seat's key is issued, into a new 0600 file; admit is the same
// receipt step with operation accept. A 202 is pending: the same intent runs again, reading the
// original slot, until it settles or the hook has no room left for another run.

// A clock the start reads, which its sleeps advance; `onSleep` runs after each.
const clocked = (onSleep = () => {}) => {
  const c = { at: 1_000, sleeps: [] };
  c.now = () => c.at;
  c.sleep = (ms) => { c.sleeps.push(ms); c.at += ms; onSleep(c); };
  return c;
};
const HOSTED_ORDER = ORDER.flatMap((sub) => (sub === "id team add-member" ? ["team invite-agent --service", "id team accept-invitation"] : [sub]));
const ACCEPT_AT = HOSTED_ORDER.indexOf("id team accept-invitation");
const accepts = (w) => w.calls.filter((a) => a.includes("accept-invitation"));
const pendingOf = (w, f, bytes, fields = {}) => w.printed({
  surface: f.surface, mode: "effect", operation: "accept", binding_id: f.binding.binding_id, attempt_key: f.call.attempt_key, intent_sha256: sha(bytes),
  status: "pending", registration: "unknown", reason: "unsettled", result: { invite_id: "inv-h", admission_id: "adm-h", certificate_id: "cert-1" }, retry_after_seconds: 5, ...fields,
});

test("with no reader home the team is read as the bound person, and the binding names no reader home", (t) => {
  const w = world(t, { hosted: true, personRead: true });
  startSeat({ env: w.env, run: w.run, publish: w.publish, ...clocked() });
  assert.deepEqual(w.calls[0], [w.client.path, "id", "team", "show-server", "--team", "crew", "--namespace", "acme.com", "--human", "did:aw:person", "--human-domain", "acme.com", "--json"]);
  assert.equal(w.frames[0].binding.team.reader_home, null);
});

test("on an owner's act a hosted team's seat takes the invitation the act came with: nobody mints, and the accept names the act", (t) => {
  const w = world(t, { hosted: true, ownerAct: true });
  const c = clocked();
  completed(startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep }));
  assert.deepEqual(w.calls.map(subcommand), HOSTED_ORDER);
  const act = w.settings.owner_act_file;
  // In place of the person's mint: the client writes the act's invitation. No person, request or response is named.
  assert.deepEqual(w.calls[ACCEPT_AT - 1], [w.client.path, "team", "invite-agent", "--service", "https://app.acme.com/api", "--team", "crew:acme.com", "--out", w.settings.hosted_invitation_file, "--owner-act", act, "--json"]);
  // The accept is the same effect, for the same arguments: the act's file is not part of its intent.
  const { binding } = w.frames[0];
  const path = join(w.home, ".aweb-seat-binding-v1", "07-intent.json");
  assert.deepEqual(JSON.parse(readFileSync(path)).call.arguments, { team: "crew", namespace: "acme.com", name: "dev-1", api_base: "https://app.acme.com/api", invitation_file: w.settings.hosted_invitation_file });
  assert.deepEqual(w.calls[ACCEPT_AT], [w.client.path, "--identity-home", binding.seat_home, "id", "team", "accept-invitation", "--team", "crew", "--namespace", "acme.com", "--name", "dev-1", "--service", "https://app.acme.com/api", "--invitation-file", w.settings.hosted_invitation_file, "--expected-binding-file", path, "--owner-act", act, "--json"]);
  assert.ok(!existsSync(w.settings.hosted_invitation_file), "the spent invitation is removed");
  assert.equal(w.frames.at(-1).steps.admit.state, "done");
});

test("an act's file that is not an absolute, clean path is refused before any call", (t) => {
  const w = world(t, { hosted: true, ownerAct: true });
  const settings = JSON.parse(w.env.OATS_SETTINGS);
  settings.owner_act_file = "act.json";
  const answer = startSeat({ env: { ...w.env, OATS_SETTINGS: JSON.stringify(settings) }, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_settings_invalid");
  assert.deepEqual(w.calls, []);
});

test("a hosted team's seat accepts the service's invitation from its own home, as admit with operation accept, and the start completes", (t) => {
  const w = world(t, { hosted: true });
  const c = clocked();
  completed(startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep }));
  assert.deepEqual(w.calls.map(subcommand), HOSTED_ORDER);
  assert.deepEqual(c.sleeps, [], "nothing waited");
  // The person mints the invitation, for the agent its request and response name, and the seat's accept spends it.
  const refs = join(w.home, ".aweb-seat-binding-v1");
  assert.deepEqual(w.calls[ACCEPT_AT - 1], [w.client.path, "team", "invite-agent", "--service", "https://app.acme.com/api", "--team", "crew:acme.com", "--request", join(refs, "03-request.json"), "--response", join(refs, "05-result.json"), "--out", w.settings.hosted_invitation_file, "--name", "dev-1", "--human", "did:aw:person", "--human-domain", "acme.com", "--json"]);
  assert.ok(!existsSync(w.settings.hosted_invitation_file), "the spent invitation is removed");

  const { binding } = w.frames[0];
  assert.equal(binding.team.admission, "hosted");
  assert.equal(binding.team.admission_home, null);
  const dir = join(w.home, ".aweb-seat-binding-v1");
  const path = join(dir, "07-intent.json");
  const intent = JSON.parse(readFileSync(path));
  assert.equal(intent.call.operation, "accept");
  assert.deepEqual(intent.call.arguments, { team: "crew", namespace: "acme.com", name: "dev-1", api_base: "https://app.acme.com/api", invitation_file: w.settings.hosted_invitation_file });
  assert.equal(intent.prior, null);
  assert.deepEqual(intent.membership, { path: w.settings.membership_handback, sha256: w.settings.membership_handback_sha256 });
  assert.deepEqual(w.calls[ACCEPT_AT], [w.client.path, "--identity-home", binding.seat_home, "id", "team", "accept-invitation", "--team", "crew", "--namespace", "acme.com", "--name", "dev-1", "--service", "https://app.acme.com/api", "--invitation-file", w.settings.hosted_invitation_file, "--expected-binding-file", path, "--json"]);
  assert.equal(w.timeouts[ACCEPT_AT], ACCEPT_TIMEOUT_MS);
  assert.equal(w.frames.at(-1).steps.admit.state, "done");
  // The accept's exact stdout is the owner's receipt, which the steps after it continue.
  const result = readFileSync(join(dir, "07-result.json"), "utf8");
  assert.equal(JSON.parse(result).operation, "accept");
  assert.deepEqual(JSON.parse(readFileSync(join(dir, "08-intent.json"))).prior.owner_receipt, { path: join(dir, "07-result.json"), sha256: sha(result) });
});

test("a refused invitation stops the start with the service's refusal, admit unstarted and nothing accepted", (t) => {
  const w = world(t, { hosted: true });
  w.answers["invite-agent"] = () => ({ status: 1, json: { error: { code: "evidence_unavailable", message: "a live read failed" } } });
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish, ...clocked() });
  assert.equal(answer.code, "evidence_unavailable");
  assert.match(answer.message, /a live read failed/);
  assert.equal(w.frames.at(-1).steps.import.state, "done");
  assert.equal(w.frames.at(-1).steps.admit.state, "unstarted");
  assert.equal(accepts(w).length, 0);
});

test("a pending accept runs again with the same intent after the service's wait, and is done when it settles", (t) => {
  const w = world(t, { hosted: true });
  let runs = 0;
  const pending = [{ reason: "unavailable", result: null }, { retry_after_seconds: null }, { retry_after_seconds: 0 }];
  w.answers.accept = (f, bytes) => (++runs <= pending.length ? pendingOf(w, f, bytes, pending[runs - 1]) : w.printed({ ...w.answers.admit(f, bytes).json, operation: "accept" }));
  const c = clocked();
  completed(startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep }));
  assert.equal(accepts(w).length, 4);
  for (const argv of accepts(w)) assert.deepEqual(argv, accepts(w)[0], "the same intent each time");
  // The service's wait, then the start's own when it names none, and never less: no spin on zero.
  assert.deepEqual(c.sleeps, [5_000, PENDING_RETRY_MS, PENDING_RETRY_MS]);
  // One attempt: intended once, then done; no frame between the runs.
  const admits = w.frames.map((f) => f.steps.admit).filter((s) => s.state !== "unstarted");
  assert.deepEqual(admits.map((s) => s.state), ["intended", "done"].concat(Array(admits.length - 2).fill("done")));
  assert.equal(new Set(admits.map((s) => s.attempt_key)).size, 1);
});

test("an accept still pending when no run fits halts with admit intended and nothing kept: no new attempt, no credit", (t) => {
  const w = world(t, { hosted: true });
  w.answers.accept = (f, bytes) => pendingOf(w, f, bytes);
  // Each wait overruns by three seconds, as a real one may: the budget is read again before each run.
  const c = clocked((c) => { c.at += 3_000; });
  const left = [];
  const run = (argv, options) => { if (argv.includes("accept-invitation")) left.push(HOOK_BUDGET_MS - (c.at - 1_000)); return w.run(argv, options); };
  const answer = startSeat({ env: w.env, run, publish: w.publish, now: c.now, sleep: c.sleep });
  assert.equal(answer.code, "seat_admission_pending");
  assert.match(answer.message, /admit stays intended/);
  for (const l of left) assert.ok(l >= ACCEPT_TIMEOUT_MS + AFTER_RUN_MS, `an accept started with ${l} ms left`);
  assert.equal(w.frames.at(-1).steps.admit.state, "intended");
  assert.equal(w.frames.filter((f) => f.steps.admit.state === "intended").length, 1, "published intended once");
  assert.ok(!existsSync(join(w.home, ".aweb-seat-binding-v1", "07-result.json")));
  assert.ok(accepts(w).length > 1);
  for (const argv of accepts(w)) assert.deepEqual(argv, accepts(w)[0]);
  // It stopped only when no further run fit.
  const end = HOOK_BUDGET_MS - (c.at - 1_000);
  assert.ok(end < ACCEPT_TIMEOUT_MS + AFTER_RUN_MS + 5_000 + 3_000, `stopped with ${end} ms left`);
  assert.equal(w.calls.at(-1), accepts(w).at(-1), "nothing runs after it");
});

test("a pending accept is read before its admission: a pending answer has none", (t) => {
  const w = world(t, { hosted: true });
  w.answers.accept = (f, bytes) => pendingOf(w, f, bytes, { result: null, reason: "transport_uncertain" });
  const c = clocked();
  assert.equal(startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep }).code, "seat_admission_pending");
});

test("a settled or pending accept whose ids differ from the ids the first 202 gave is not taken", (t) => {
  for (const [what, later] of [
    ["pending with another admission", (w, f, bytes) => pendingOf(w, f, bytes, { result: { invite_id: "inv-h", admission_id: "adm-other", certificate_id: "cert-1" } })],
    ["admitted with another certificate", (w, f, bytes) => { const j = w.answers.admit(f, bytes).json; return w.printed({ ...j, operation: "accept", admission: { ...j.admission, certificate_id: "cert-other" } }); }],
  ]) {
    const w = world(t, { hosted: true });
      let runs = 0;
    w.answers.accept = (f, bytes) => (++runs === 1 ? pendingOf(w, f, bytes) : later(w, f, bytes));
    const c = clocked();
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep });
    assert.equal(answer.code, "seat_native_unreadable", what);
    assert.match(answer.message, /admit stays intended/, what);
    assert.equal(accepts(w).length, 2, what);
    assert.equal(w.frames.at(-1).steps.admit.state, "intended", what);
  }
});

test("a hosted accept that is not current, or refused, stops at once with admit intended", (t) => {
  for (const [what, answer, code] of [
    ["not current", (w, f, bytes) => w.printed({ ...pendingOf(w, f, bytes).json, status: "not_current", registration: "revoked" }), "seat_admission_not_current"],
    ["refused", () => ({ status: 1, json: { error: { code: "invitation_already_accepted", message: "accepted by another body" } } }), "invitation_already_accepted"],
  ]) {
    const w = world(t, { hosted: true });
      w.answers.accept = (f, bytes) => answer(w, f, bytes);
    const c = clocked();
    const got = startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep });
    assert.equal(got.code, code, what);
    assert.equal(accepts(w).length, 1, what);
    assert.deepEqual(c.sleeps, [], what);
    assert.equal(w.frames.at(-1).steps.admit.state, "intended", what);
  }
});

test("a controller's pending admission is not run again: its route is unchanged", (t) => {
  const w = world(t);
  const real = w.answers.admit;
  w.answers.admit = (f, bytes) => w.printed({ ...real(f, bytes).json, status: "pending", registration: "unknown", retry_after_seconds: 1 });
  const c = clocked();
  assert.equal(startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep }).code, "seat_admission_pending");
  assert.equal(w.calls.filter((a) => a.includes("add-member")).length, 1);
  assert.deepEqual(c.sleeps, []);
});

test("a pending accept whose wait is past the hook's window, or past any number, halts without another run", (t) => {
  for (const after of [3600, 2 ** 64]) {
    const w = world(t, { hosted: true });
      // A uint64 beyond JavaScript's exact integers, as the client prints it.
    w.answers.accept = (f, bytes) => { const p = pendingOf(w, f, bytes); const stdout = p.stdout.replace('"retry_after_seconds":5', `"retry_after_seconds":${after === 2 ** 64 ? "18446744073709551616" : after}`); return { ...p, json: JSON.parse(stdout), stdout }; };
    const c = clocked();
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep });
    assert.equal(answer.code, "seat_admission_pending", String(after));
    assert.equal(accepts(w).length, 1, String(after));
    assert.deepEqual(c.sleeps, [], String(after));
  }
});

test("a pending accept outside native's closed pending variant is not taken, and is not run again", (t) => {
  const changes = {
    "an admission": { admission: { team_id: "crew:acme.com" } },
    "a known registration": { registration: "current" },
    "another reason": { reason: "later" },
    "a result without its ids": { result: { invite_id: "inv-h" } },
    "a result that is not ids": { result: "adm-h" },
    "a negative wait": { retry_after_seconds: -1 },
    "a fractional wait": { retry_after_seconds: 1.5 },
    "a wait that is text": { retry_after_seconds: "5" },
    "no result": { result: undefined },
    "no wait": { retry_after_seconds: undefined },
    "a member of its own": { extra: true },
    "a result with a member of its own": { result: { invite_id: "inv-h", admission_id: "adm-h", certificate_id: "cert-1", extra: "x" } },
  };
  for (const [what, change] of Object.entries(changes)) {
    const w = world(t, { hosted: true });
      // An undefined member is left out of the printed answer.
    w.answers.accept = (f, bytes) => { const p = pendingOf(w, f, bytes, change); return w.printed(JSON.parse(p.stdout)); };
    const c = clocked();
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep });
    assert.equal(answer.code, "seat_native_unreadable", what);
    assert.equal(accepts(w).length, 1, what);
    assert.equal(w.frames.at(-1).steps.admit.state, "intended", what);
  }
});

test("a pending accept for another attempt, intent, binding or operation is not taken, and is not run again", (t) => {
  for (const [what, change] of Object.entries({
    attempt_key: { attempt_key: "00000000-0000-4000-8000-000000000000" },
    intent_sha256: { intent_sha256: "0".repeat(64) },
    binding_id: { binding_id: "00000000-0000-4000-8000-000000000000" },
    operation: { operation: "admit" },
  })) {
    const w = world(t, { hosted: true });
      w.answers.accept = (f, bytes) => pendingOf(w, f, bytes, change);
    const c = clocked();
    assert.equal(startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep }).code, "seat_native_unreadable", what);
    assert.equal(accepts(w).length, 1, what);
  }
});

test("a hosted accept is done only with its whole Admission: a certificate id and the certificate's digest", (t) => {
  for (const [what, change] of Object.entries({
    "no certificate id": { certificate_id: undefined },
    "an empty certificate id": { certificate_id: "" },
    "no certificate digest": { certificate_sha256: undefined },
    "a digest that is not 64 lowercase hex": { certificate_sha256: "C".repeat(64) },
  })) {
    const w = world(t, { hosted: true });
      w.answers.accept = (f, bytes) => { const j = w.answers.admit(f, bytes).json; return w.printed(JSON.parse(JSON.stringify({ ...j, operation: "accept", admission: { ...j.admission, ...change } }))); };
    const c = clocked();
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep });
    assert.equal(answer.code, "seat_native_unreadable", what);
    assert.match(answer.message, /admit stays intended/, what);
    assert.equal(accepts(w).length, 1, what);
    assert.equal(w.frames.at(-1).steps.admit.state, "intended", what);
    assert.ok(!w.calls.some((a) => a.includes("fetch-cert")), what);
  }
});

// The hand-off admission: the seat's admit request goes to the admitter through a private
// directory, and the admitter's guarded admission answers there; whoever holds the key elsewhere.
const HANDOFF_ORDER = ORDER.filter((sub) => sub !== "id team add-member");
const ADMIT_INTENT = "07-intent.json";
// The admitter: it reads the request the seat handed off and writes the guarded admission's stdout.
const admitter = (w, answer = (f, bytes) => w.answers.admit(f, bytes)) => {
  const dir = w.settings.team_admission_handoff;
  const request = readdirSync(dir).find((n) => n.endsWith(".admit.json"));
  if (!request) return false;
  const bytes = readFileSync(join(dir, request));
  const reply = join(dir, request.replace(/\.admit\.json$/, ".admit-answer.json"));
  writeFileSync(`${reply}.part`, answer(JSON.parse(bytes), bytes).stdout, { mode: 0o600 });
  renameSync(`${reply}.part`, reply);
  return true;
};

test("a hand-off team's seat hands its admit request to the admitter and takes its guarded admission as admit, and the start completes", (t) => {
  const w = world(t, { handoff: true });
  const c = clocked((c) => { if (c.sleeps.length === 2) admitter(w); });
  completed(startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep }));
  assert.deepEqual(w.calls.map(subcommand), HANDOFF_ORDER, "the seat runs no admission itself");
  assert.deepEqual(c.sleeps, [ANSWER_POLL_MS, ANSWER_POLL_MS]);

  const { binding } = w.frames[0];
  assert.equal(binding.team.admission, "handoff");
  assert.equal(binding.team.admission_home, null);
  const dir = join(w.home, ".aweb-seat-binding-v1");
  const intent = readFileSync(join(dir, ADMIT_INTENT));
  // The request is the admit effect's input, byte for byte, named by the binding.
  assert.deepEqual(readFileSync(join(w.settings.team_admission_handoff, `${binding.binding_id}.admit.json`)), intent);
  assert.equal(statSync(join(w.settings.team_admission_handoff, `${binding.binding_id}.admit.json`)).mode & 0o777, 0o600);
  assert.equal(JSON.parse(intent).call.operation, "admit");
  // It carries what the admitter, on another computer, needs and may not read here: the seat's
  // installed chain as an ID chain header, and the person's hand-back, both public and covered by
  // the request's own digest.
  assert.deepEqual(JSON.parse(intent).evidence, {
    seat_chain: Buffer.from(SEAT_CHAIN).toString("base64url"),
    membership: readFileSync(w.settings.membership_handback).toString("base64"),
  });
  // The admitter's answer is the owner's receipt, which the steps after it continue.
  const answer = readFileSync(join(w.settings.team_admission_handoff, `${binding.binding_id}.admit-answer.json`), "utf8");
  assert.equal(readFileSync(join(dir, "07-result.json"), "utf8"), answer);
  assert.equal(w.frames.at(-1).steps.admit.state, "done");
  const prior = JSON.parse(readFileSync(join(dir, "08-intent.json"))).prior;
  assert.deepEqual(prior.owner_receipt, { path: join(dir, "07-result.json"), sha256: sha(answer) });
  // The Admission names the admit intent the seat handed off, which binds its receipt to this attempt.
  assert.deepEqual(prior.intent, { path: join(dir, ADMIT_INTENT), sha256: sha(intent) });
});

test("a founder's own team admits its seat from the founder home: the start runs the hand-off's admission itself", (t) => {
  const w = world(t, { founder: true });
  completed(startSeat({ env: w.env, run: w.run, publish: w.publish }));
  assert.deepEqual(w.calls.map(subcommand), ORDER);
  const { binding } = w.frames[0];
  assert.deepEqual([binding.team.admission, binding.team.admission_home], ["handoff", null]);
  const dir = join(w.home, ".aweb-seat-binding-v1");
  const admit = w.calls.find((a) => a.includes("add-member"));
  assert.deepEqual(admit, [w.settings.client_path, "id", "team", "add-member", "--team", "crew", "--namespace", "acme.com", "--did", SEAT_KEY, "--name", "dev-1", "--local", "--expected-binding-file", join(dir, ADMIT_INTENT), "--founder-home", w.settings.team_founder_home, "--json"]);
  const intent = readFileSync(join(dir, ADMIT_INTENT));
  assert.deepEqual(Object.keys(JSON.parse(intent).evidence), ["seat_chain", "membership"]);
  assert.deepEqual(JSON.parse(readFileSync(join(dir, "08-intent.json"))).prior.intent, { path: join(dir, ADMIT_INTENT), sha256: sha(intent) });
});

test("a founder home another run holds leaves admit intended, and it is not run again", (t) => {
  const w = world(t, { founder: true });
  w.answers.admit = () => ({ status: 1, json: { error: { code: "seat_binding_unavailable", message: "held by another run" } } });
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_binding_unavailable");
  assert.equal(w.calls.filter((a) => a.includes("add-member")).length, 1);
  assert.equal(w.frames.at(-1).steps.admit.state, "intended");
});

test("a colleague's start asks the key holder the same until it admits the seat", (t) => {
  const w = world(t, { keyHolder: true });
  const admitted = w.answers.admit, not = ["key_holder_waiting", "seat_binding_unavailable", "key_holder_waiting"];
  let asked = 0;
  w.answers.admit = (f, bytes) => asked < not.length ? { status: 1, json: { error: { code: not[asked++], message: "waiting for Ada's computer" } } } : admitted(f, bytes);
  const c = clocked();
  completed(startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep }));
  const admits = w.calls.filter((a) => a.includes("add-member"));
  assert.equal(admits.length, 4);
  const dir = join(w.home, ".aweb-seat-binding-v1");
  for (const argv of admits) assert.deepEqual(argv, [w.settings.client_path, "id", "team", "add-member", "--team", "crew", "--namespace", "acme.com", "--did", SEAT_KEY, "--name", "dev-1", "--local", "--expected-binding-file", join(dir, ADMIT_INTENT), "--key-holder", "--json"]);
  assert.equal(w.timeouts[w.calls.indexOf(admits[0])], KEY_HOLDER_TIMEOUT_MS);
  assert.equal(w.frames.filter((f) => f.steps.admit.state === "intended").length, 1, "one attempt");
  assert.equal(w.frames[0].binding.team.admission, "handoff");
});

test("an agent the key holder admits is one whose start completes: each asking leaves the steps after it their time", (t) => {
  // Each asking takes all it may, and so does each step after it.
  for (let waits = 0, stopped = false; !stopped; waits++) {
    const w = world(t, { keyHolder: true });
    const admitted = w.answers.admit;
    let asked = 0;
    w.answers.admit = (f, bytes) => asked++ < waits ? { status: 1, json: { error: { code: "key_holder_waiting", message: "waiting" } } } : admitted(f, bytes);
    const c = clocked();
    const run = (argv, options) => { const a = w.run(argv, options); if (asked > 0) c.at += options.timeoutMs; return a; };
    const answer = startSeat({ env: w.env, run, publish: w.publish, now: c.now, sleep: c.sleep });
    stopped = !answer.ok;
    if (!stopped) continue;
    assert.equal(answer.code, "key_holder_waiting");
    assert.ok(waits > 2, `stopped after ${waits} waits`);
    assert.equal(w.frames.at(-1).steps.admit.state, "intended");
  }
});

test("a key holder that does not answer in time ends the start, saying whose computer it waits for; one that refuses ends it at once", (t) => {
  const w = world(t, { keyHolder: true });
  w.answers.admit = () => ({ status: 1, json: { error: { code: "key_holder_waiting", message: "waiting for Ada's computer to let this agent into crew" } } });
  const c = clocked();
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep });
  assert.deepEqual([answer.ok, answer.code, answer.message, answer.refusal], [false, "key_holder_waiting", ...Array(2).fill("waiting for Ada's computer to let this agent into crew")]);
  const waiting = w.calls.filter((a) => a.includes("add-member"));
  assert.ok(waiting.length > 1);
  assert.ok(waiting.every((argv) => argv.includes("--key-holder") && !argv.includes("--founder-home")));
  const end = HOOK_BUDGET_MS - c.at;
  const needs = KEY_HOLDER_TIMEOUT_MS + 3 * FINISH_TIMEOUT_MS + AFTER_RUN_MS;
  assert.ok(end < needs + 2 * PENDING_RETRY_MS, `stopped with ${end} ms left`);

  const refused = world(t, { keyHolder: true });
  refused.answers.admit = () => ({ status: 2, json: { error: { code: "not_in_team", message: "no" } } });
  assert.equal(startSeat({ env: refused.env, run: refused.run, publish: refused.publish }).code, "not_in_team");
  const admits = refused.calls.filter((a) => a.includes("add-member"));
  assert.equal(admits.length, 1);
  assert.ok(admits[0].includes("--key-holder") && !admits[0].includes("--founder-home"));
});

test("an own-domain founder's organisation start admits from the founder home on its machine", async (t) => {
  // This fork's rule (lib/seat-settings.mjs, admissionSettings); upstream (1915daa8) asks the key holder here too.
  await t.test("the founder home admits the new seat, and it connects", (t) => {
    const w = world(t, { organisationFounder: true, personRead: true });
    completed(startSeat({ env: w.env, run: w.run, publish: w.publish, ...clocked() }));
    assert.deepEqual(w.calls.map(subcommand), ORDER);
    assert.ok(w.calls.find((argv) => argv.includes("add-member")).includes("--founder-home"));
    assert.ok(w.calls.every((argv) => !argv.includes("--key-holder")));
    assert.equal(w.frames.at(-1).steps.connect.state, "done");
  });
});

// Upstream's test (1915daa8), as it stands there, out until this line takes its rule.
const UPSTREAMS_ADMISSION = "this line still admits from a founder home on its machine; it moves to the team's key holder in a step of its own (lib/seat-settings.mjs, admissionSettings)";
test("an own-domain founder's first organisation start needs a reachable holder", { skip: UPSTREAMS_ADMISSION }, async (t) => {
  await t.test("a holder's answer lets the new seat connect", (t) => {
    const w = world(t, { organisationFounder: true, personRead: true });
    completed(startSeat({ env: w.env, run: w.run, publish: w.publish, ...clocked() }));
    assert.deepEqual(w.calls.map(subcommand), ORDER);
    assert.ok(w.calls.find((argv) => argv.includes("add-member")).includes("--key-holder"));
    assert.ok(w.calls.every((argv) => !argv.includes("--founder-home")));
    assert.equal(w.frames.at(-1).steps.connect.state, "done");
  });

  await t.test("an absent holder leaves one admission pending and the seat disconnected", (t) => {
    const w = world(t, { organisationFounder: true, personRead: true });
    w.answers.admit = () => ({ status: 1, json: { error: { code: "key_holder_waiting", message: "waiting for the founder's computer" } } });
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish, ...clocked() });
    assert.equal(answer.code, "key_holder_waiting");
    const calls = w.calls.filter((argv) => argv.includes("add-member"));
    assert.ok(calls.length > 1);
    assert.ok(calls[0].includes("--key-holder"));
    for (const argv of calls.slice(1)) assert.deepEqual(argv, calls[0]);
    assert.ok(w.calls.every((argv) => !argv.includes("--founder-home")));
    const { admit, certificate, connect, wake } = w.frames.at(-1).steps;
    assert.equal(admit.state, "intended");
    for (const step of [certificate, connect, wake]) assert.deepEqual(step, { state: "unstarted" });
  });
});

test("only a hand-off's admit request carries evidence", (t) => {
  const w = world(t);
  completed(startSeat({ env: w.env, run: w.run, publish: w.publish, ...clocked() }));
  const intent = JSON.parse(readFileSync(join(w.home, ".aweb-seat-binding-v1", ADMIT_INTENT)));
  assert.equal(intent.call.operation, "admit");
  assert.equal("evidence" in intent, false);
});

test("a hand-off whose seat home holds no installed chain hands nothing off", (t) => {
  const w = world(t, { handoff: true });
  const imported = w.answers.import;
  w.answers.import = (f, bytes) => { const answer = imported(f, bytes); rmSync(join(f.binding.seat_home, "id-chain.json")); return answer; };
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish, ...clocked() });
  assert.equal(answer.code, "seat_artifacts_unsafe");
  assert.match(answer.message, /id-chain\.json/);
  assert.deepEqual(w.frames.at(-1).steps.admit, { state: "unstarted" }, "admit is not published");
  assert.deepEqual(readdirSync(w.settings.team_admission_handoff), []);
});

test("a hand-off whose hand-back changed since the start hands nothing off", (t) => {
  const w = world(t, { handoff: true });
  const imported = w.answers.import;
  w.answers.import = (f, bytes) => { writeFileSync(w.settings.membership_handback, "{\"m\":2}\n"); return imported(f, bytes); };
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish, ...clocked() });
  assert.equal(answer.code, "seat_settings_mismatch");
  assert.match(answer.message, /membership_handback/);
  assert.deepEqual(w.frames.at(-1).steps.admit, { state: "unstarted" }, "admit is not published");
  assert.deepEqual(readdirSync(w.settings.team_admission_handoff), []);
});

test("with no answer while the hook still has room, the hand-off stops with admit intended and its request handed off", (t) => {
  const w = world(t, { handoff: true });
  const c = clocked();
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep });
  assert.equal(answer.code, "seat_admission_unanswered");
  assert.match(answer.message, new RegExp(w.settings.team_admission_handoff));
  assert.match(answer.message, /admit stays intended/);
  assert.equal(w.frames.at(-1).steps.admit.state, "intended");
  assert.equal(readdirSync(w.settings.team_admission_handoff).filter((n) => n.endsWith(".admit.json")).length, 1);
});

test("a hand-off answer that is not this attempt's admission is not taken as done", (t) => {
  const w = world(t, { handoff: true });
  const other = (f, bytes) => w.printed({ ...w.answers.admit(f, bytes).json, attempt_key: "another" });
  const c = clocked((c) => { if (c.sleeps.length === 1) admitter(w, other); });
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish, now: c.now, sleep: c.sleep });
  assert.equal(answer.code, "seat_native_unreadable");
  assert.equal(w.frames.at(-1).steps.admit.state, "intended");
});

test("a hand-off directory open to others refuses before any call", (t) => {
  const w = world(t, { handoff: true });
  chmodSync(w.settings.team_admission_handoff, 0o755);
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish, ...clocked() });
  assert.equal(answer.code, "seat_settings_invalid");
  assert.equal(w.calls.length, 0);
});

test("a program's seat: no instance record, soul or wake; its home is marked before anything acts from it, and it starts nothing", (t) => {
  const w = world(t);
  rmSync(join(w.home, "instance.json"));
  delete w.env.OATS_SOUL_ID;
  delete w.env.OATS_HARNESS;
  const connect = w.answers.connect;
  w.answers.connect = (f, bytes) => { const a = connect(f, bytes); return { ...a, json: { ...a.json, agent_type: "program" } }; };
  const marked = [];
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish, program: { created: (home) => marked.push([home, w.calls.map(subcommand).at(-1)]) } });
  assert.deepEqual(answer, { ok: true });
  assert.deepEqual(w.calls.map(subcommand), ORDER.slice(0, -1), "every step of an agent's seat but the wake");
  const { binding, steps } = w.frames.at(-1);
  assert.deepEqual(marked, [[binding.seat_home, "id create --local"]]);
  assert.deepEqual(binding.soul, { id: "program", resolution_revision: "program" });
  assert.equal(steps.connect.state, "done");
  assert.deepEqual(steps.wake, { state: "unstarted" });
});

test("a program's seat that the service gives another label is refused, with its connect done for the undo", (t) => {
  for (const label of ["agent", undefined]) {
    const w = world(t);
    const connect = w.answers.connect;
    w.answers.connect = (f, bytes) => { const a = connect(f, bytes); return { ...a, json: { ...a.json, ...(label ? { agent_type: label } : {}) } }; };
    const answer = startSeat({ env: w.env, run: w.run, publish: w.publish, program: { created() {} } });
    assert.equal(answer.ok, false);
    assert.match(answer.message, /seat_label_refused|gave this seat the label/);
    assert.equal(w.frames.at(-1).steps.connect.state, "done");
  }
});

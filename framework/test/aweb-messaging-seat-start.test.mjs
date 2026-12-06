// aweb.messaging's spawn: every read the seat binding needs, through the pinned client; the
// guarded create, bound to its attempt and intent and published intended before it runs; the check
// before issuance on the seat that create made; then a refusal before invite, the first effect the
// native client offers no guard for (seat-binding r4 §4-§5; coordinator 436325e1). A create that
// ran leaves the seat partial: its step stays in the receipt, and retire keeps the home.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AFTER_RUN_MS, CREATE_TIMEOUT_MS, HOOK_BUDGET_MS, NATIVE_TIMEOUT_MS, startSeat } from "../oats-package/capabilities/aweb-messaging/lib/seat-start.mjs";

const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const MACHINE_KEY = "did:key:z6MkMachine";
const SEAT_KEY = "did:key:z6MkSeat";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function world(t) {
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
  const origins = Object.fromEntries(Object.keys(settings).map((k) => [`/${k}`, { kind: "host", at: "oats-local.yaml" }]));
  const env = {
    OATS_INSTANCE_HOME: home, OATS_SOUL_ID: "acme/dev", OATS_DEFAULT_TEAM_ID: "crew:acme.com",
    OATS_SETTINGS: JSON.stringify(settings), OATS_SETTINGS_ORIGINS: JSON.stringify(origins),
  };
  const calls = [], frames = [];
  const answers = {
    "show-server": { status: 0, json: { status: "ok", team_id: "crew:acme.com", server_url: "https://app.acme.com/api", registry_url: "https://registry.acme.com", team_did_key: "did:key:z6MkTeam" } },
    resolve: (f) => ({ status: 0, json: { surface: f.surface, mode: "resolve", binding: { ...f.expected, issuer: { ...f.expected.issuer, did_key: MACHINE_KEY } }, machine: {}, team: {} } }),
    before_create: (f) => ({ status: 0, json: { surface: f.surface, mode: "check", stage: "before_create", binding_id: f.binding.binding_id, seat_home: "fresh" } }),
    create: (f, bytes) => ({ status: 0, json: { surface: f.surface, mode: "effect", operation: "create", binding_id: f.binding.binding_id, attempt_key: f.call.attempt_key, intent_sha256: sha(bytes), status: "created", seat: { did_key: SEAT_KEY } } }),
    before_issue: (f) => ({ status: 0, json: { surface: f.surface, mode: "check", stage: "before_issue", binding_id: f.binding.binding_id, seat: f.seat } }),
  };
  const timeouts = [];
  const run = (argv, options = {}) => {
    calls.push(argv);
    timeouts.push(options.timeoutMs);
    if (argv.includes("show-server")) return answers["show-server"];
    const i = argv.indexOf("--expected-binding-file");
    if (i >= 0) {
      const bytes = readFileSync(argv[i + 1]);
      const f = JSON.parse(bytes);
      if (f.mode === "effect") return answers.create(f, bytes);
      return answers[f.mode === "resolve" ? "resolve" : f.stage](f);
    }
    throw new Error(`unexpected call ${argv.join(" ")}`);
  };
  const publish = (receipt) => frames.push(structuredClone(receipt));
  return { root, home, settings, env, calls, timeouts, frames, answers, run, publish, client };
}

const subcommand = (argv) => argv.slice(argv.indexOf("id"), argv.indexOf("id") + 3).join(" ");

test("the reads pass, frame 1 binds the seat, create runs for its published attempt, before_issue checks its seat, and the spawn refuses before invite", (t) => {
  const w = world(t);
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.ok, false);
  assert.equal(answer.code, "seat_effect_guard_unavailable");
  assert.match(answer.message, /^the seat stops before invite: this version of the aweb client has no guarded invite/);
  assert.match(answer.message, /nothing was issued/);
  assert.doesNotMatch(answer.message, /nothing was dispatched/);

  assert.deepEqual(w.calls.map(subcommand), ["id team show-server", "id seat-binding preflight", "id seat-binding preflight", "id create --local", "id seat-binding preflight"]);
  for (const argv of w.calls) assert.equal(argv[0], w.client.path, "every call runs the pinned client");
  assert.deepEqual(w.calls[0], [w.client.path, "--identity-home", w.settings.team_reader_home, "id", "team", "show-server", "--team", "crew", "--namespace", "acme.com", "--json"]);

  const { binding, steps } = w.frames[0];
  for (const s of Object.values(steps)) assert.deepEqual(s, { state: "unstarted" });
  assert.equal(binding.issuer.did_key, MACHINE_KEY);
  assert.equal(binding.team.api_base, "https://app.acme.com/api", "server_url carried verbatim");
  assert.equal(binding.team.service_origin, "https://app.acme.com");
  assert.equal(binding.team.registry_url, "https://registry.acme.com");
  assert.equal(binding.team.admission_home, w.settings.team_admission_home);
  assert.deepEqual(binding.team.delivery, { mode: "session", runtime_owner: "external-session", primary_identity_home: binding.seat_home });
  assert.deepEqual(binding.soul, { id: "acme/dev", resolution_revision: "rev-7" });
  assert.equal(binding.instance_home, w.home);
  assert.equal(binding.person, "did:aw:person");

  const dir = join(w.home, ".aweb-seat-binding-v1");
  assert.equal(lstatSync(dir).mode & 0o777, 0o700);
  const membership = { path: w.settings.membership_handback, sha256: w.settings.membership_handback_sha256 };
  const check = JSON.parse(readFileSync(join(dir, "binding-before_create.json"), "utf8"));
  assert.deepEqual(check.binding, binding);
  assert.deepEqual(check.membership, membership);
  assert.equal(lstatSync(join(dir, "binding-before_create.json")).mode & 0o777, 0o600);

  // The create effect is the receipt's intent file, its exact bytes the attempt's intent, and the
  // step is published intended, with that attempt and intent, before create runs.
  const intentPath = join(dir, "01-intent.json");
  const intentBytes = readFileSync(intentPath);
  const effect = JSON.parse(intentBytes);
  assert.deepEqual(Object.keys(effect), ["surface", "mode", "binding", "seat", "call", "prior", "membership"]);
  assert.deepEqual(effect.surface, { name: "standing-seat-binding", version: 1 });
  assert.equal(effect.mode, "effect");
  assert.deepEqual(effect.binding, binding);
  assert.equal(effect.seat, null);
  assert.equal(effect.prior, null);
  assert.deepEqual(effect.membership, membership);
  assert.deepEqual(Object.keys(effect.call), ["operation", "attempt_key", "arguments"]);
  assert.equal(effect.call.operation, "create");
  assert.match(effect.call.attempt_key, UUID_RE);
  assert.deepEqual(effect.call.arguments, {});
  assert.notEqual(effect.call.attempt_key, binding.binding_id, "the attempt is not the binding");
  assert.equal(lstatSync(intentPath).mode & 0o777, 0o600);

  assert.deepEqual(w.calls[3], [w.client.path, "--identity-home", binding.seat_home, "id", "create", "--local", "--expected-binding-file", intentPath, "--json"]);
  assert.equal(w.timeouts[3], CREATE_TIMEOUT_MS, "create runs with its own limit");
  assert.ok(CREATE_TIMEOUT_MS > 60_000, "past the create's own 60-second check deadline");
  for (const i of [0, 1, 2, 4]) assert.equal(w.timeouts[i], NATIVE_TIMEOUT_MS);

  const intent = { path: intentPath, sha256: sha(intentBytes) };
  const attempt_key = effect.call.attempt_key;
  assert.equal(w.frames.length, 3);
  assert.deepEqual(w.frames[1].binding, binding);
  assert.deepEqual(w.frames[1].steps.create, { state: "intended", attempt_key, intent });
  const resultPath = join(dir, "01-result.json");
  const resultBytes = readFileSync(resultPath);
  assert.deepEqual(w.frames[2].steps.create, { state: "done", attempt_key, intent, result: { path: resultPath, sha256: sha(resultBytes) } });
  for (const frame of w.frames.slice(1)) {
    for (const [s, step] of Object.entries(frame.steps)) if (s !== "create") assert.deepEqual(step, { state: "unstarted" }, s);
  }
  const created = JSON.parse(resultBytes);
  assert.equal(created.status, "created");
  assert.deepEqual(created.seat, { did_key: SEAT_KEY });
  assert.equal(created.intent_sha256, intent.sha256);

  // before_issue checks the seat that create answered, with the same binding and membership.
  const issue = JSON.parse(readFileSync(join(dir, "binding-before_issue.json"), "utf8"));
  assert.deepEqual(issue, { surface: { name: "standing-seat-binding", version: 1 }, mode: "check", stage: "before_issue", binding, seat: { did_key: SEAT_KEY }, membership });
  assert.deepEqual(w.calls[4], [w.client.path, "id", "seat-binding", "preflight", "--expected-binding-file", join(dir, "binding-before_issue.json"), "--json"]);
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
    assert.equal(answer.code, "seat_effect_guard_unavailable", status);
    assert.equal(w.frames[2].steps.create.state, "done", status);
  }
});

test("a refused before_issue stops with create done and nothing issued", (t) => {
  const w = world(t);
  w.answers.before_issue = () => ({ status: 2, json: { error: { code: "seat_binding_mismatch", message: "the seat holds an installed chain" } } });
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.code, "seat_binding_mismatch");
  assert.match(answer.message, /the seat holds an installed chain/);
  assert.equal(w.frames.length, 3);
  assert.equal(w.frames[2].steps.create.state, "done");
  assert.equal(w.frames[2].steps.invite.state, "unstarted");
});

test("create starts only with its limit and the time after it left: otherwise the start stops before the intent, unstarted", (t) => {
  const w = world(t);
  let clock = 1_000;
  const now = () => clock;
  const run = (argv, options) => { const a = w.run(argv, options); if (w.calls.length === 3) clock += HOOK_BUDGET_MS - CREATE_TIMEOUT_MS - AFTER_RUN_MS + 1; return a; };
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
  const publish = (receipt) => { w.publish(receipt); if (receipt.steps.create.state === "intended") clock += HOOK_BUDGET_MS - CREATE_TIMEOUT_MS - AFTER_RUN_MS + 1; };
  const answer = startSeat({ env: w.env, run: w.run, publish, now });
  assert.equal(answer.code, "seat_start_out_of_time");
  assert.match(answer.message, /intent stays published, intended/);
  assert.equal(w.calls.length, 3, "create is not run");
  assert.equal(w.frames.length, 2);
  assert.equal(w.frames[1].steps.create.state, "intended");
  assert.ok(existsSync(join(w.home, ".aweb-seat-binding-v1", "01-intent.json")), "the intent is kept");
});

test("before_issue starts only with its limit and the time after it left: otherwise the start stops after create, done", (t) => {
  const w = world(t);
  let clock = 1_000;
  const now = () => clock;
  const run = (argv, options) => { const a = w.run(argv, options); if (w.calls.length === 4) clock += HOOK_BUDGET_MS - NATIVE_TIMEOUT_MS - AFTER_RUN_MS + 1; return a; };
  const answer = startSeat({ env: w.env, run, publish: w.publish, now });
  assert.equal(answer.code, "seat_start_out_of_time");
  assert.match(answer.message, /before the check before issuance/);
  assert.match(answer.message, /partial/);
  assert.equal(w.calls.length, 4);
  assert.equal(w.frames[2].steps.create.state, "done");
});

test("a run with exactly its limit and the time after it left starts", (t) => {
  for (const [after, left] of [[3, CREATE_TIMEOUT_MS + AFTER_RUN_MS], [4, NATIVE_TIMEOUT_MS + AFTER_RUN_MS]]) {
    const w = world(t);
    let clock = 1_000;
    const now = () => clock;
    const run = (argv, options) => { const a = w.run(argv, options); if (w.calls.length === after) clock += HOOK_BUDGET_MS - left; return a; };
    const answer = startSeat({ env: w.env, run, publish: w.publish, now });
    assert.equal(answer.code, "seat_effect_guard_unavailable", `after call ${after}`);
    assert.equal(w.calls.length, 5, `after call ${after}`);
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
  assert.equal(answer.code, "seat_effect_guard_unavailable");
});

test("the hook's time is the kernel's limit for a spawn hook that publishes its receipt", () => {
  const core = readFileSync(new URL("../lib/core.mjs", import.meta.url), "utf8");
  assert.equal(HOOK_BUDGET_MS, Number(core.match(/const SPAWN_HOOK_TIMEOUT_MS = ([0-9_]+);/)[1].replaceAll("_", "")));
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

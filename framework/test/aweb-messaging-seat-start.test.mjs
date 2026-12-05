// aweb.messaging's spawn: every read the seat binding needs, through the pinned client, then a
// refusal before the first effect, because native create does not yet bind the expected home,
// intent and attempt (seat-binding r4 §4; coordinator ad07eb9d). Nothing is created anywhere.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startSeat } from "../oats-package/capabilities/aweb-messaging/lib/seat-start.mjs";

const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const MACHINE_KEY = "did:key:z6MkMachine";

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
  };
  const run = (argv) => {
    calls.push(argv);
    if (argv.includes("show-server")) return answers["show-server"];
    const i = argv.indexOf("--expected-binding-file");
    if (i >= 0) {
      const f = JSON.parse(readFileSync(argv[i + 1], "utf8"));
      return answers[f.mode === "resolve" ? "resolve" : f.stage](f);
    }
    throw new Error(`unexpected call ${argv.join(" ")}`);
  };
  const publish = (receipt) => frames.push(structuredClone(receipt));
  return { root, home, settings, env, calls, frames, answers, run, publish, client };
}

const subcommand = (argv) => argv.slice(argv.indexOf("id"), argv.indexOf("id") + 3).join(" ");

test("the reads pass, frame 1 binds the seat, and the spawn refuses before create", (t) => {
  const w = world(t);
  const answer = startSeat({ env: w.env, run: w.run, publish: w.publish });
  assert.equal(answer.ok, false);
  assert.equal(answer.code, "seat_effect_guard_unavailable");
  assert.match(answer.message, /create/);
  assert.match(answer.message, /nothing was dispatched/);

  assert.deepEqual(w.calls.map(subcommand), ["id team show-server", "id seat-binding preflight", "id seat-binding preflight"]);
  for (const argv of w.calls) assert.equal(argv[0], w.client.path, "every call runs the pinned client");
  assert.deepEqual(w.calls[0], [w.client.path, "--identity-home", w.settings.team_reader_home, "id", "team", "show-server", "--team", "crew", "--namespace", "acme.com", "--json"]);
  assert.ok(!w.calls.some((a) => a.includes("create")), "create is never called");

  assert.equal(w.frames.length, 1);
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
  assert.ok(!existsSync(binding.seat_home), "no seat home exists");

  const dir = join(w.home, ".aweb-seat-binding-v1");
  assert.equal(lstatSync(dir).mode & 0o777, 0o700);
  const check = JSON.parse(readFileSync(join(dir, "binding-before_create.json"), "utf8"));
  assert.deepEqual(check.binding, binding);
  assert.deepEqual(check.membership, { path: w.settings.membership_handback, sha256: w.settings.membership_handback_sha256 });
  assert.equal(lstatSync(join(dir, "binding-before_create.json")).mode & 0o777, 0o600);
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


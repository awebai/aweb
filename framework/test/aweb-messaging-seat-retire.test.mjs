import "../scripts/test-file-tmpdir.mjs";
// aweb.messaging's retire: it undoes what the seat receipt it was handed proves the start did
// outside the home. With no step started and no seat home, there is nothing to delete; a seat home
// the receipt does not account for is an incomplete cleanup that keeps the home (seat-binding r4
// §5-6).
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { SEAT_HOME, STEPS, artifactRefs, initialReceipt, withStep } from "../oats-package/capabilities/aweb-messaging/lib/receipt.mjs";
import { retireSeat } from "../oats-package/capabilities/aweb-messaging/lib/seat-retire.mjs";
import { cli, fixture, hookCapability, pathsNamed, recoveryRootOf, spawn, write } from "./helpers/retire-work-safety-fixture.mjs";

function home(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "aweb-retire-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const h = join(root, "dev-1");
  mkdirSync(h);
  return h;
}
const receiptFor = (h) => initialReceipt({ binding_id: "0b6f0f5e-6a0e-4c4b-9a52-2c3a4f1b7d10", instance_home: h, seat_home: join(h, ".aweb-standing-seat") });

test("no receipt and no seat home: nothing to delete", (t) => {
  const h = home(t);
  assert.deepEqual(retireSeat({ OATS_INSTANCE_HOME: h, OATS_META: "{}" }), { meta: { retired: false, reason: "nothing-to-delete" } });
  assert.deepEqual(retireSeat({ OATS_INSTANCE_HOME: h }), { meta: { retired: false, reason: "nothing-to-delete" } });
});

test("a receipt with every step unstarted: nothing to delete", (t) => {
  const h = home(t);
  assert.deepEqual(retireSeat({ OATS_INSTANCE_HOME: h, OATS_META: JSON.stringify(receiptFor(h)) }), { meta: { retired: false, reason: "nothing-to-delete" } });
});

// A seat whose steps up to `last` are done, with the admission's result in its home.
const CERTIFICATE = "0babb54a-1a31-4030-b9a5-ac90baad5ed7";
function startedSeat(h, last, team = {}) {
  const binding = { ...receiptFor(h).binding, client: { path: "/pair/aweb" }, team: { id: "admin:acme.example", name: "admin", namespace: "acme.example", ...team } };
  let r = initialReceipt(binding);
  for (const s of STEPS.slice(0, STEPS.indexOf(last) + 1)) {
    const bytes = JSON.stringify({ admission: { team_id: binding.team.id, certificate_id: CERTIFICATE } });
    mkdirSync(artifactRefs(h).dir, { recursive: true });
    writeFileSync(artifactRefs(h).result(s), bytes);
    const pin = (path) => ({ path, sha256: createHash("sha256").update(bytes).digest("hex") });
    r = withStep(r, s, { state: "done", attempt_key: "k", intent: pin("/i"), result: pin(artifactRefs(h).result(s)) });
  }
  return r;
}
const settings = JSON.stringify({ team_founder_home: "/founder" });
function retire(h, receipt, { env = { OATS_SETTINGS: settings }, answer = () => ({ status: 0, json: {} }) } = {}) {
  const ran = [];
  const result = retireSeat({ OATS_INSTANCE_HOME: h, OATS_META: JSON.stringify(receipt), ...env }, (argv) => { ran.push(argv); return answer(argv); });
  return { ...result, ran };
}
const deregister = (h) => ["/pair/aweb", "wake", "deregister", "--home", h];
const remove = ["/pair/aweb", "id", "team", "remove-member", "--team", "admin", "--namespace", "acme.example", "--cert-id", CERTIFICATE, "--founder-home", "/founder", "--json"];

test("a started agent is deregistered from wakes and its membership revoked", (t) => {
  const h = home(t);
  const r = retire(h, startedSeat(h, "wake"));
  assert.deepEqual(r.ran, [deregister(h), remove]);
  assert.deepEqual(r.meta, { retired: true });
});

test("an agent of a hosted team leaves it with its own key, through the team's service", (t) => {
  const h = home(t), hosted = { admission: "hosted", api_base: "https://app.example/api" };
  const r = retire(h, startedSeat(h, "wake", hosted), { env: { OATS_SETTINGS: "{}" } });
  assert.deepEqual(r.ran, [deregister(h), ["/pair/aweb", "--identity-home", join(h, SEAT_HOME), "id", "team", "leave", "--team", "admin", "--namespace", "acme.example", "--cert-id", CERTIFICATE, "--service", "https://app.example/api", "--json"]]);
  assert.deepEqual(r.meta, { retired: true });
  const refused = retire(h, startedSeat(h, "wake", hosted), { env: { OATS_SETTINGS: "{}" }, answer: (argv) => argv.includes("leave") ? { status: 2, json: { error: { code: "roster_reduction_unavailable", message: "no" } } } : { status: 0, json: {} } });
  assert.equal(refused.meta.reason, "seat_member");
  assert.equal(refused.refusal, undefined);
  assert.match(refused.warning, /aweb id team leave: no;.*home is kept/);
});

test("a start that stopped before its admission has nothing to undo outside the home", (t) => {
  const h = home(t);
  const r = retire(h, startedSeat(h, "import"));
  assert.deepEqual(r.ran, []);
  assert.deepEqual(r.meta, { retired: true });
});

test("a step that fails keeps the home, saying why", (t) => {
  const h = home(t);
  const failing = (verb) => ({ answer: (argv) => argv.includes(verb) ? { status: 1, json: { error: { code: "x", message: "rate limit exceeded" } } } : { status: 0, json: {} } });
  const wake = retire(h, startedSeat(h, "wake"), failing("deregister"));
  assert.equal(wake.meta.reason, "seat_wake_registered");
  assert.deepEqual(wake.ran, [deregister(h)], "the membership is left for the next retire");
  const member = retire(h, startedSeat(h, "wake"), failing("remove-member"));
  assert.equal(member.meta.reason, "seat_member");
  assert.match(member.warning, /rate limit exceeded/);
});

test("what the key holder was asked is asked again, once its time is past; a member it admitted leaves through it, with its own key", (t) => {
  const h = home(t), env = { OATS_SETTINGS: JSON.stringify({ team_key_holder: true }) };
  const team = { admission: "handoff", registry_url: "https://registry.example", api_base: "https://aweb.example" };
  const intent = join(h, "admit.json");
  writeFileSync(intent, JSON.stringify({ call: { arguments: { team: "admin", namespace: "acme.example", did: "did:key:z6MkSeat", name: "dev-1" } } }));
  const asked = withStep(startedSeat(h, "import", team), "admit", { state: "intended", attempt_key: "k", intent: { path: intent, sha256: "0".repeat(64) } });
  const { binding } = asked;
  const answered = (fields = {}) => {
    const json = {
      surface: { name: "standing-seat-binding", version: 1 }, mode: "effect", operation: "admit", binding_id: binding.binding_id, attempt_key: "k", intent_sha256: "0".repeat(64),
      status: "already_admitted", registration: "current", ...fields,
      admission: { team_id: binding.team.id, registry_url: "https://registry.example", member_did_key: "did:key:z6MkSeat", certificate_id: CERTIFICATE },
    };
    return { status: 0, json, stdout: `${JSON.stringify(json)}\n` };
  };
  const again = ["/pair/aweb", "id", "team", "add-member", "--team", "admin", "--namespace", "acme.example", "--did", "did:key:z6MkSeat", "--name", "dev-1", "--local", "--expected-binding-file", intent, "--key-holder", "--json"];
  const leave = ["/pair/aweb", "--identity-home", join(h, SEAT_HOME), "id", "team", "leave", "--team", "admin", "--namespace", "acme.example", "--cert-id", CERTIFICATE, "--service", "https://aweb.example", "--key-holder", "--json"];

  const none = retire(h, asked, { env, answer: () => ({ status: 1, json: { error: { code: "key_holder_unanswered", message: "no" } } }) });
  assert.deepEqual([none.ran, none.meta], [[again], { retired: true }]);
  const late = retire(h, asked, { env, answer: (argv) => argv.includes("add-member") ? answered() : { status: 0, json: {} } });
  assert.deepEqual([late.ran, late.meta], [[again, leave], { retired: true }]);
  for (const not of [{ status: "pending", registration: "unknown" }, { attempt_key: "another" }]) {
    const kept = retire(h, asked, { env, answer: () => answered(not) });
    assert.deepEqual([kept.ran, kept.meta.reason], [[again], "seat_admission_unsettled"]);
  }
  const unknown = retire(h, asked, { env, answer: () => ({ status: 1, json: { error: { code: "key_holder_waiting", message: "waiting for Ada" } } }) });
  assert.equal(unknown.meta.reason, "seat_admission_unsettled");
  assert.match(unknown.warning, /waiting for Ada/);
  const started = retire(h, startedSeat(h, "wake", team), { env });
  assert.deepEqual([started.ran, started.meta], [[deregister(h), leave], { retired: true }]);
  const off = retire(h, startedSeat(h, "wake", team), { env, answer: (argv) => argv.includes("leave") ? { status: 1, json: { error: { code: "key_holder_waiting", message: "Waiting for Ada's computer" } } } : { status: 0, json: {} } });
  assert.equal(off.meta.reason, "seat_member");
  assert.equal(off.refusal, "Waiting for Ada's computer");
  assert.match(off.warning, /Waiting for Ada's computer.*home is kept/);
});

test("an admission whose outcome is not known, or not the receipt's, keeps the home", (t) => {
  const h = home(t);
  const intended = withStep(startedSeat(h, "import"), "admit", { state: "intended", attempt_key: "k", intent: { path: "/i", sha256: "0".repeat(64) } });
  assert.equal(retire(h, intended).meta.reason, "seat_admission_unsettled");
  const done = startedSeat(h, "admit");
  writeFileSync(artifactRefs(h).result("admit"), "{}");
  const changed = retire(h, done);
  assert.equal(changed.meta.reason, "seat_admission_unreadable");
  assert.deepEqual(changed.ran, []);
});

test("a team whose key is elsewhere: the answer names the certificate for whoever holds it", (t) => {
  const h = home(t);
  const r = retire(h, startedSeat(h, "admit"), { env: { OATS_SETTINGS: "{}" } });
  assert.equal(r.meta.reason, "seat_member");
  assert.match(r.warning, new RegExp(`admin:acme.example.*${CERTIFICATE}`));
  assert.deepEqual(r.ran, []);
});

test("a seat home with no started step is an incomplete cleanup", (t) => {
  const h = home(t);
  mkdirSync(join(h, ".aweb-standing-seat"));
  const answer = retireSeat({ OATS_INSTANCE_HOME: h, OATS_META: JSON.stringify(receiptFor(h)) });
  assert.equal(answer.meta.reason, "seat_home_unaccounted");
});

test("a home that moved since its binding refuses to reconcile", (t) => {
  const h = home(t);
  const answer = retireSeat({ OATS_INSTANCE_HOME: h, OATS_META: JSON.stringify(receiptFor("/elsewhere/dev-1")) });
  assert.equal(answer.meta.reason, "binding_instance_home_mismatch");
});

test("a receipt that is not this capability's shape refuses to reconcile", (t) => {
  const h = home(t);
  const answer = retireSeat({ OATS_INSTANCE_HOME: h, OATS_META: JSON.stringify({ v: 9 }) });
  assert.equal(answer.meta.reason, "seat_receipt_unreadable");
});

test("a receipt whose binding does not name this version's seat home is a mismatch, and the real seat home is still accounted for", (t) => {
  const h = home(t);
  mkdirSync(join(h, ".aweb-standing-seat"));
  const { seat_home, ...withoutSeat } = receiptFor(h).binding;
  for (const binding of [withoutSeat, { ...withoutSeat, seat_home: join(h, ".aweb-elsewhere") }]) {
    const r = retireSeat({ OATS_INSTANCE_HOME: h, OATS_META: JSON.stringify({ ...receiptFor(h), binding }) });
    assert.equal(r.meta.retired, false);
    assert.equal(r.meta.reason, "binding_seat_home_mismatch", JSON.stringify(binding.seat_home));
    assert.match(r.warning, /\.aweb-standing-seat/);
  }
});

test("a receipt whose binding names another seat home is a mismatch even when no seat home exists", (t) => {
  const h = home(t);
  const r = retireSeat({ OATS_INSTANCE_HOME: h, OATS_META: JSON.stringify({ ...receiptFor(h), binding: { ...receiptFor(h).binding, seat_home: join(h, ".aweb-elsewhere") } }) });
  assert.equal(r.meta.reason, "binding_seat_home_mismatch");
});

// A real retire of a home whose capability declares what aweb.messaging's manifest does.
const RETIREMENT = JSON.parse(readFileSync(new URL("../oats-package/capabilities/aweb-messaging/oats.json", import.meta.url), "utf8")).retirement;
test("a retired agent's key is in no recovery copy; a retire that fails keeps it in the home", () => {
  for (const [purpose, hook, kept] of [["gone", "", false], ["kept", `console.log(JSON.stringify({ meta: { retired: false, reason: "not yet" } }));`, true]]) {
    const capability = hookCapability(hook);
    capability["acme.hook"].manifest.retirement = RETIREMENT;
    const f = fixture({ capabilities: capability });
    const spawned = spawn(f, purpose);
    write(join(spawned.home, "notes", "x.md"), "an authored note\n");
    const key = join(spawned.home, SEAT_HOME, "signing.key");
    write(key, "a private key\n");
    const retired = cli(f, ["retire", basename(spawned.home), "--json"]);
    assert.equal(retired.status === 0, !kept, `${retired.stdout}${retired.stderr}`);
    assert.equal(existsSync(key), kept);
    assert.notDeepEqual(pathsNamed(recoveryRootOf(spawned.home), "x.md"), [], "a recovery was made");
    assert.deepEqual(pathsNamed(recoveryRootOf(spawned.home), "signing.key"), []);
  }
});

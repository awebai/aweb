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
import { LEAVE_ASK_AGAIN_MS, LEAVE_WAIT_MS, retireSeat } from "../oats-package/capabilities/aweb-messaging/lib/seat-retire.mjs";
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
const WORKSPACE = "cf391a4b-db0d-4e44-a0b0-563e815ca0ca";
const MEMBER = "did:key:z6MkSeat";
const TEAM = "admin:acme.example";
const BASE = "https://aweb.example";
function startedSeat(h, last, team = {}) {
  const binding = { ...receiptFor(h).binding, client: { path: "/pair/aweb" }, team: { id: TEAM, name: "admin", namespace: "acme.example", api_base: BASE, ...team } };
  let r = initialReceipt(binding);
  for (const s of STEPS.slice(0, STEPS.indexOf(last) + 1)) {
    const bytes = JSON.stringify(s === "connect"
      ? { status: "connected", team_id: binding.team.id, aweb_url: binding.team.api_base, workspace_id: WORKSPACE }
      : { admission: { team_id: binding.team.id, certificate_id: CERTIFICATE, member_did_key: MEMBER } });
    mkdirSync(artifactRefs(h).dir, { recursive: true });
    writeFileSync(artifactRefs(h).result(s), bytes);
    const pin = (path) => ({ path, sha256: createHash("sha256").update(bytes).digest("hex") });
    r = withStep(r, s, { state: "done", attempt_key: "k", intent: pin("/i"), result: pin(artifactRefs(h).result(s)) });
  }
  return r;
}
const settings = JSON.stringify({ team_founder_home: "/founder" });
function nativeSuccess(argv) {
  if (argv.includes("delete")) return { status: 0, json: {
    identity_deleted: true, alias_released: true, release: {
      effect: "retire_member", outcome: "confirmed", code: "retired_and_revoked", team_id: TEAM,
      subject: { did: MEMBER }, target: { workspace_id: WORKSPACE, certificate_id: CERTIFICATE },
    },
  } };
  if (argv.includes("leave") || argv.includes("remove-member")) return { status: 0, json: {
    status: argv.includes("leave") ? "left" : "revoked", team_id: TEAM, certificate_id: CERTIFICATE,
  } };
  return { status: 0, json: {} };
}

/** A clock no test waits on: `sleep` moves `now`, and `slept` lists the waits. */
function clocked() {
  let at = 0;
  const slept = [];
  return { now: () => at, sleep: (ms) => { slept.push(ms); at += ms; }, slept, pass: (ms) => { at += ms; } };
}

function retire(h, receipt, { env = { OATS_SETTINGS: settings }, answer = nativeSuccess, clock = clocked(), program } = {}) {
  const ran = [];
  const result = retireSeat({ OATS_INSTANCE_HOME: h, OATS_META: JSON.stringify(receipt), ...env }, (argv) => { ran.push(argv); return answer(argv); }, { ...clock, program });
  return { ...result, ran, slept: clock.slept };
}
const deregister = (h) => ["/pair/aweb", "wake", "deregister", "--home", h];
const remove = ["/pair/aweb", "id", "team", "remove-member", "--team", "admin", "--namespace", "acme.example", "--cert-id", CERTIFICATE, "--founder-home", "/founder", "--json"];

const exactRetire = (h, ...controller) => ["/pair/aweb", "--identity-home", join(h, SEAT_HOME), "workspace", "delete", WORKSPACE,
  "--retire-member", "--expect-certificate", CERTIFICATE, ...controller, "--json"];

test("a connected agent's exact workspace is retired with its own credential and the founder selector", (t) => {
  const h = home(t);
  const r = retire(h, startedSeat(h, "wake"));
  assert.deepEqual(r.ran, [deregister(h), exactRetire(h, "--founder-home", "/founder")]);
  assert.deepEqual(r.meta, { retired: true });
});

test("after a move of its client, a retire runs the client the settings pin; else the binding's, as before a move existed", (t) => {
  const h = home(t);
  const moved = join(h, "..", "aweb-new");
  writeFileSync(moved, "new client bytes\n");
  const pinned = (sha256) => JSON.stringify({ team_founder_home: "/founder", client_path: moved, client_sha256: sha256 });
  const r = retire(h, startedSeat(h, "wake"), { env: { OATS_SETTINGS: pinned(createHash("sha256").update("new client bytes\n").digest("hex")) } });
  const onMoved = (argv) => [moved, ...argv.slice(1)];
  assert.deepEqual(r.ran, [onMoved(deregister(h)), onMoved(exactRetire(h, "--founder-home", "/founder"))]);
  assert.deepEqual(r.meta, { retired: true });
  // Bytes that are not the digest the settings pin are never run: the binding's client is, as before.
  const other = retire(h, startedSeat(h, "wake"), { env: { OATS_SETTINGS: pinned("0".repeat(64)) } });
  assert.deepEqual(other.ran, [deregister(h), exactRetire(h, "--founder-home", "/founder")]);
});

test("an admitted seat whose connect never started only releases its exact certificate", (t) => {
  const h = home(t);
  const r = retire(h, startedSeat(h, "admit"));
  assert.deepEqual(r.ran, [remove]);
  assert.deepEqual(r.meta, { retired: true });
});

test("a started but unconfirmed connect keeps the home without revoking the certificate", (t) => {
  const h = home(t);
  const receipt = withStep(startedSeat(h, "certificate"), "connect", {
    state: "intended", attempt_key: "c", intent: { path: "/i", sha256: "0".repeat(64) },
  });
  const uncertain = retire(h, receipt);
  assert.deepEqual(uncertain.ran, []);
  assert.equal(uncertain.meta.reason, "seat_workspace_unsettled");
  const done = startedSeat(h, "connect");
  writeFileSync(artifactRefs(h).result("connect"), "{}");
  const changed = retire(h, done);
  assert.deepEqual(changed.ran, []);
  assert.equal(changed.meta.reason, "seat_workspace_unsettled");
});

test("a program's connect that was not confirmed runs again with its own intent, and the workspace it names is retired", (t) => {
  const h = home(t);
  const certified = startedSeat(h, "certificate");
  const intent = artifactRefs(h).intent("connect"), bytes = JSON.stringify({ call: { operation: "connect" } });
  writeFileSync(intent, bytes);
  const pinned = createHash("sha256").update(bytes).digest("hex");
  const receipt = withStep(certified, "connect", { state: "intended", attempt_key: "c", intent: { path: intent, sha256: pinned } });
  const connect = ["/pair/aweb", "--identity-home", join(h, SEAT_HOME), "team", "connect", "--team", TEAM, "--service", BASE, "--expected-binding-file", intent, "--json"];
  const says = (fields) => (argv) => argv.includes("connect") ? { status: 0, json: { status: "connected", team_id: TEAM, aweb_url: BASE, workspace_id: WORKSPACE,
    binding_id: receipt.binding.binding_id, attempt_key: "c", intent_sha256: pinned, ...fields } } : nativeSuccess(argv);
  const settled = retire(h, receipt, { program: true, answer: says({}) });
  assert.deepEqual([settled.ran, settled.meta], [[connect, exactRetire(h, "--founder-home", "/founder")], { retired: true }]);
  // An answer that is not this attempt's, another team's or a refusal revokes nothing.
  for (const other of [{ attempt_key: "another" }, { intent_sha256: "1".repeat(64) }, { binding_id: "another" }, { team_id: "other:acme.example" }, { workspace_id: "" }]) {
    const kept = retire(h, receipt, { program: true, answer: says(other) });
    assert.deepEqual([kept.ran, kept.meta.reason], [[connect], "seat_workspace_unsettled"], JSON.stringify(other));
  }
  // An intent that is not the bytes that the receipt pins runs nothing, and an agent's connect is never run again.
  assert.deepEqual(retire(h, receipt, { answer: says({}) }).ran, []);
  writeFileSync(intent, "{}");
  const changed = retire(h, receipt, { program: true, answer: says({}) });
  assert.deepEqual([changed.ran, changed.meta.reason], [[], "seat_workspace_unsettled"]);
});

test("a workspace release must confirm the exact workspace, certificate and member", (t) => {
  const h = home(t);
  const receipt = startedSeat(h, "connect");
  for (const change of [
    (json) => { json.release.outcome = "pending"; },
    (json) => { json.release.target.workspace_id = "another"; },
    (json) => { json.release.target.certificate_id = "another"; },
    (json) => { json.release.subject.did = "another"; },
    (json) => { json.release.team_id = "another"; },
    (json) => { json.alias_released = false; },
  ]) {
    const r = retire(h, receipt, { answer(argv) {
      const response = nativeSuccess(argv);
      change(response.json);
      return response;
    } });
    assert.equal(r.meta.reason, "seat_workspace_unsettled");
    assert.deepEqual(r.ran, [exactRetire(h, "--founder-home", "/founder")]);
  }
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
  const pending = retire(h, startedSeat(h, "wake", hosted), { env: { OATS_SETTINGS: "{}" },
    answer: (argv) => argv.includes("leave") ? { status: 0, json: { status: "pending", team_id: TEAM, certificate_id: CERTIFICATE } } : nativeSuccess(argv) });
  assert.equal(pending.meta.reason, "seat_member");
  assert.match(pending.warning, /revocation is pending/);
});

test("a hosted team's service answers a leave pending and completes it a little later: the retire asks the same leave again while its wait lasts, and no longer", (t) => {
  const h = home(t), hosted = { admission: "hosted", api_base: "https://app.example/api" };
  const leave = ["/pair/aweb", "--identity-home", join(h, SEAT_HOME), "id", "team", "leave", "--team", "admin", "--namespace", "acme.example", "--cert-id", CERTIFICATE, "--service", "https://app.example/api", "--json"];
  const said = (status) => ({ status: 0, json: { status, team_id: TEAM, certificate_id: CERTIFICATE } });
  /** A service that answers the leave `answers[n]` the n-th time it is asked, and the last from then on. */
  const service = (...answers) => { let asked = 0; return (argv) => argv.includes("leave") ? answers[Math.min(asked++, answers.length - 1)] : nativeSuccess(argv); };
  const leaves = (r) => r.ran.filter((argv) => argv.includes("leave"));

  // Pending, pending, left: asked three times, the same request, five seconds apart, and retired.
  const settled = retire(h, startedSeat(h, "wake", hosted), { env: { OATS_SETTINGS: "{}" }, answer: service(said("pending"), said("pending"), said("left")) });
  assert.deepEqual(settled.meta, { retired: true });
  assert.deepEqual(leaves(settled), [leave, leave, leave]);
  assert.deepEqual(settled.slept, [LEAVE_ASK_AGAIN_MS, LEAVE_ASK_AGAIN_MS]);

  // Left at once: asked once, and no wait.
  const atOnce = retire(h, startedSeat(h, "wake", hosted), { env: { OATS_SETTINGS: "{}" }, answer: service(said("left")) });
  assert.deepEqual([atOnce.meta, leaves(atOnce).length, atOnce.slept], [{ retired: true }, 1, []]);

  // Pending for as long as it is asked: the wait ends, and the home is kept as before.
  const never = retire(h, startedSeat(h, "wake", hosted), { env: { OATS_SETTINGS: "{}" }, answer: service(said("pending")) });
  assert.equal(never.meta.reason, "seat_member");
  assert.match(never.warning, /revocation is pending/);
  assert.deepEqual(never.slept, Array(LEAVE_WAIT_MS / LEAVE_ASK_AGAIN_MS).fill(LEAVE_ASK_AGAIN_MS));
  assert.equal(leaves(never).length, 1 + LEAVE_WAIT_MS / LEAVE_ASK_AGAIN_MS);

  // An ask that itself takes the rest of the wait is the last.
  const slow = clocked();
  let asked = 0;
  const outlasted = retire(h, startedSeat(h, "wake", hosted), { env: { OATS_SETTINGS: "{}" }, clock: slow,
    answer: (argv) => { if (!argv.includes("leave")) return nativeSuccess(argv); if (asked++ === 1) slow.pass(LEAVE_WAIT_MS); return said("pending"); } });
  assert.deepEqual([outlasted.meta.reason, leaves(outlasted).length, outlasted.slept], ["seat_member", 2, [LEAVE_ASK_AGAIN_MS]]);

  // A refusal, or an answer that is neither, ends the wait where it is given.
  const refusedLater = retire(h, startedSeat(h, "wake", hosted), { env: { OATS_SETTINGS: "{}" },
    answer: service(said("pending"), { status: 2, json: { error: { code: "roster_reduction_unavailable", message: "no" } } }, said("left")) });
  assert.deepEqual([refusedLater.meta.reason, leaves(refusedLater).length], ["seat_member", 2]);
  assert.match(refusedLater.warning, /aweb id team leave: no;/);

});

test("a start that stopped before its admission has nothing to undo outside the home", (t) => {
  const h = home(t);
  const r = retire(h, startedSeat(h, "import"));
  assert.deepEqual(r.ran, []);
  assert.deepEqual(r.meta, { retired: true });
});

test("a step that fails keeps the home, saying why", (t) => {
  const h = home(t);
  const failing = (verb) => ({ answer: (argv) => argv.includes(verb) ? { status: 1, json: { error: { code: "x", message: "rate limit exceeded" } } } : nativeSuccess(argv) });
  const wake = retire(h, startedSeat(h, "wake"), failing("deregister"));
  assert.equal(wake.meta.reason, "seat_wake_registered");
  assert.deepEqual(wake.ran, [deregister(h)], "the membership is left for the next retire");
  const member = retire(h, startedSeat(h, "wake"), failing("delete"));
  assert.equal(member.meta.reason, "seat_workspace_unsettled");
  assert.match(member.warning, /rate limit exceeded/);
});

test("what the key holder was asked is asked again, once its time is past; a member it admitted leaves through it, with its own key", (t) => {
  const h = home(t), env = { OATS_SETTINGS: JSON.stringify({ team_key_holder: true }) };
  const team = { admission: "handoff", registry_url: "https://registry.example", api_base: "https://aweb.example" };
  const suspended = startedSeat(h, "import", team);
  const intent = artifactRefs(h).intent("admit");
  const input = JSON.stringify({ call: { arguments: { team: "admin", namespace: "acme.example", did: MEMBER, name: "dev-1" } } });
  writeFileSync(intent, input);
  const digest = createHash("sha256").update(input).digest("hex");
  const asked = withStep(suspended, "admit", { state: "intended", attempt_key: "k", intent: { path: intent, sha256: digest } });
  const { binding } = asked;
  const answered = (fields = {}) => {
    const json = {
      surface: { name: "standing-seat-binding", version: 1 }, mode: "effect", operation: "admit", binding_id: binding.binding_id, attempt_key: "k", intent_sha256: digest,
      status: "already_admitted", registration: "current", ...fields,
      admission: { team_id: binding.team.id, registry_url: "https://registry.example", member_did_key: "did:key:z6MkSeat", certificate_id: CERTIFICATE },
    };
    return { status: 0, json, stdout: `${JSON.stringify(json)}\n` };
  };
  const again = ["/pair/aweb", "id", "team", "add-member", "--team", "admin", "--namespace", "acme.example", "--did", "did:key:z6MkSeat", "--name", "dev-1", "--local", "--expected-binding-file", intent, "--key-holder", "--json"];
  const leave = ["/pair/aweb", "--identity-home", join(h, SEAT_HOME), "id", "team", "leave", "--team", "admin", "--namespace", "acme.example", "--cert-id", CERTIFICATE, "--service", "https://aweb.example", "--key-holder", "--json"];

  const late = retire(h, asked, { env, answer: (argv) => argv.includes("add-member") ? answered() : nativeSuccess(argv) });
  assert.deepEqual([late.ran, late.meta], [[again, leave], { retired: true }]);
  // The holder answers a leave when a person is there: its pending answer is not waited for.
  const waiting = retire(h, asked, { env, answer: (argv) => argv.includes("add-member") ? answered()
    : argv.includes("leave") ? { status: 0, json: { status: "pending", team_id: TEAM, certificate_id: CERTIFICATE } } : nativeSuccess(argv) });
  assert.deepEqual([waiting.ran, waiting.meta.reason, waiting.slept], [[again, leave], "seat_member", []]);
  for (const not of [{ status: "pending", registration: "unknown" }, { attempt_key: "another" }]) {
    const kept = retire(h, asked, { env, answer: () => answered(not) });
    assert.deepEqual([kept.ran, kept.meta.reason], [[again], "seat_admission_unsettled"]);
  }
  const unknown = retire(h, asked, { env, answer: () => ({ status: 1, json: { error: { code: "key_holder_waiting", message: "waiting for Ada" } } }) });
  assert.equal(unknown.meta.reason, "seat_admission_unsettled");
  assert.match(unknown.warning, /waiting for Ada/);
  const started = retire(h, startedSeat(h, "wake", team), { env });
  assert.deepEqual([started.ran, started.meta], [[deregister(h), exactRetire(h, "--key-holder")], { retired: true }]);
  const off = retire(h, startedSeat(h, "wake", team), { env, answer: (argv) => argv.includes("delete")
    ? { status: 1, json: { release: { outcome: "pending", next_step: "Waiting for Ada's computer" } } } : nativeSuccess(argv) });
  assert.equal(off.meta.reason, "seat_workspace_unsettled");
  assert.match(off.warning, /Waiting for Ada's computer.*home.*kept/);
  writeFileSync(intent, "{}");
  const changed = retire(h, asked, { env });
  assert.deepEqual(changed.ran, []);
  assert.equal(changed.meta.reason, "seat_admission_unreadable");
});

test("a founder home's admission that did not end is asked again: the member it names is removed, and any other answer keeps the home", (t) => {
  const h = home(t);
  const team = { admission: "handoff", registry_url: "https://registry.example" };
  const suspended = startedSeat(h, "import", team);
  const intent = artifactRefs(h).intent("admit");
  const request = JSON.stringify({ call: { arguments: { team: "admin", namespace: "acme.example", did: MEMBER, name: "dev-1" } } });
  writeFileSync(intent, request);
  const pinned = createHash("sha256").update(request).digest("hex");
  const asked = withStep(suspended, "admit", { state: "intended", attempt_key: "k", intent: { path: intent, sha256: pinned } });
  const { binding } = asked;
  const answered = (fields = {}, admission = {}) => {
    const json = {
      surface: { name: "standing-seat-binding", version: 1 }, mode: "effect", operation: "admit", binding_id: binding.binding_id, attempt_key: "k", intent_sha256: pinned,
      status: "admitted", registration: "current", ...fields,
      admission: { team_id: binding.team.id, registry_url: "https://registry.example", member_did_key: "did:key:z6MkSeat", certificate_id: CERTIFICATE, ...admission },
    };
    return { status: 0, json, stdout: `${JSON.stringify(json)}\n` };
  };
  const again = ["/pair/aweb", "id", "team", "add-member", "--team", "admin", "--namespace", "acme.example", "--did", "did:key:z6MkSeat", "--name", "dev-1", "--local", "--expected-binding-file", intent, "--founder-home", "/founder", "--json"];
  const admission = (answer) => ({ answer: (argv) => argv.includes("add-member") ? answer : nativeSuccess(argv) });

  // The start admitted nothing (this run admits), or its answer was lost: the member is removed.
  for (const status of ["admitted", "recovered", "already_admitted"]) {
    const r = retire(h, asked, admission(answered({ status })));
    assert.deepEqual([r.ran, r.meta], [[again, remove], { retired: true }], status);
  }
  // A retire that ran before removed the member: nothing is left to remove.
  const removed = retire(h, asked, admission(answered({ status: "not_current", registration: "revoked" })));
  assert.deepEqual([removed.ran, removed.meta], [[again], { retired: true }]);

  // Whatever does not say that, of this attempt, keeps the home, and removes nothing.
  const kept = {
    "pending": answered({ status: "pending", registration: "unknown" }),
    "not current under a stale key": answered({ status: "not_current", registration: "stale_key" }),
    "not current, invalid": answered({ status: "not_current", registration: "invalid" }),
    "another attempt's": answered({ attempt_key: "another" }),
    "another intent's": answered({ intent_sha256: "1".repeat(64) }),
    "another binding's": answered({ binding_id: "another" }),
    "another seat's": answered({}, { member_did_key: "did:key:z6MkOther" }),
    "another team's": answered({}, { team_id: "other:acme.example" }),
    "revoked, of another seat": answered({ status: "not_current", registration: "revoked" }, { member_did_key: "did:key:z6MkOther" }),
    "revoked, of another attempt": answered({ status: "not_current", registration: "revoked", attempt_key: "another" }),
    "admitted with no certificate": answered({}, { certificate_id: "" }),
    "admitted, registration unknown": answered({ registration: "unknown" }),
    "no JSON": { status: 0, json: null, stdout: "" },
    "ended by its limit": { status: -1, json: null, stdout: "" },
  };
  for (const [what, answer] of Object.entries(kept)) {
    const r = retire(h, asked, admission(answer));
    assert.deepEqual([r.ran, r.meta], [[again], { retired: false, reason: "seat_admission_unsettled" }], what);
    assert.match(r.warning, /home is kept, and the next retire asks again/, what);
  }
  const held = retire(h, asked, admission({ status: 1, json: { error: { code: "seat_binding_unavailable", message: "founder home /founder stayed held by other runs" } } }));
  assert.deepEqual([held.ran, held.meta.reason], [[again], "seat_admission_unsettled"]);
  assert.match(held.warning, /stayed held by other runs/);

  // The removal that fails keeps the home, and the next retire asks and removes again.
  const failing = retire(h, asked, { answer: (argv) => argv.includes("add-member") ? answered({ status: "already_admitted" }) : { status: 1, json: { error: { code: "x", message: "rate limit exceeded" } } } });
  assert.deepEqual([failing.ran, failing.meta.reason], [[again, remove], "seat_member"]);

  // A request at another path than the fixed one asks nothing.
  const lost = retire(h, withStep(suspended, "admit", { state: "intended", attempt_key: "k", intent: { path: join(h, "gone.json"), sha256: pinned } }), admission(answered()));
  assert.deepEqual([lost.ran, lost.meta.reason], [[], "seat_admission_unreadable"]);
  assert.match(lost.warning, /original admission intent could not be verified/);

  // A request that is not the bytes the receipt pins asks nothing: the founder home would sign for
  // whatever the file names now.
  writeFileSync(intent, JSON.stringify({ call: { arguments: { team: "admin", namespace: "acme.example", did: "did:key:z6MkOther", name: "x" } } }));
  const changed = retire(h, asked, admission(answered()));
  assert.deepEqual([changed.ran, changed.meta.reason], [[], "seat_admission_unreadable"]);
  assert.match(changed.warning, /original admission intent could not be verified/);
});

test("a founder home is asked again only for a hand-off binding: a hosted or a team-key-home binding asks nothing", (t) => {
  for (const team of [{ admission: "hosted", api_base: "https://app.example/api" }, { admission_home: "/team-key" }]) {
    const h = home(t);
    const started = startedSeat(h, "import", team);
    const intent = artifactRefs(h).intent("admit");
    const request = JSON.stringify({ call: { arguments: { team: "admin", namespace: "acme.example", did: MEMBER, name: "dev-1" } } });
    writeFileSync(intent, request);
    const pinned = createHash("sha256").update(request).digest("hex");
    const asked = withStep(started, "admit", { state: "intended", attempt_key: "k", intent: { path: intent, sha256: pinned } });
    const r = retire(h, asked);
    assert.deepEqual([r.ran, r.meta], [[], { retired: false, reason: "seat_admission_unsettled" }], JSON.stringify(team));
  }
});

test("a hosted seat a machine started on its owner's act: its own record says whether it was admitted, and nothing is sent", (t) => {
  const h = home(t), team = { admission: "hosted", api_base: "https://app.example/api" };
  const env = { OATS_SETTINGS: JSON.stringify({ owner_act_file: "/machine/handed/act.json" }) };
  const intent = artifactRefs(h).intent("admit"), invitation = join(h, "invitation");
  const started = startedSeat(h, "import", team);
  const request = JSON.stringify({ call: { arguments: { team: "admin", namespace: "acme.example", name: "dev-1", api_base: team.api_base, invitation_file: invitation } } });
  writeFileSync(intent, request);
  const pinned = createHash("sha256").update(request).digest("hex");
  const asked = withStep(started, "admit", { state: "intended", attempt_key: "k", intent: { path: intent, sha256: pinned } });
  const { binding } = asked;
  const seat = ["/pair/aweb", "--identity-home", join(h, SEAT_HOME), "id", "team"];
  const outcome = [...seat, "accept-invitation", "--team", "admin", "--namespace", "acme.example", "--name", "dev-1", "--service", team.api_base, "--invitation-file", invitation, "--expected-binding-file", intent, "--outcome", "--json"];
  const leave = [...seat, "leave", "--team", "admin", "--namespace", "acme.example", "--cert-id", CERTIFICATE, "--service", team.api_base, "--json"];
  const says = (fields) => (argv) => argv.includes("--outcome") ? { status: 0, json: {
    surface: { name: "standing-seat-binding", version: 1 }, mode: "effect", operation: "accept", binding_id: binding.binding_id, attempt_key: "k", intent_sha256: pinned, ...fields,
  } } : nativeSuccess(argv);
  const admission = { team_id: binding.team.id, registry_url: "https://registry.example", member_did_key: MEMBER, certificate_id: CERTIFICATE, certificate_sha256: "0".repeat(64) };

  // Admitted: the member its record names leaves through the team's service.
  writeFileSync(invitation, "the invitation the start wrote");
  const member = retire(h, asked, { env, answer: says({ status: "admitted", admission }) });
  assert.deepEqual([member.ran, member.meta], [[outcome, leave], { retired: true }]);
  // After a move of its client, the client the settings pin reads that record, and leaves.
  const moved = join(h, "aweb-new"), movedEnv = { owner_act_file: "/machine/handed/act.json", client_path: moved, client_sha256: createHash("sha256").update("new client bytes\n").digest("hex") };
  writeFileSync(moved, "new client bytes\n");
  const after = retire(h, asked, { env: { OATS_SETTINGS: JSON.stringify(movedEnv) }, answer: says({ status: "admitted", admission }) });
  assert.deepEqual([after.ran, after.meta], [[[moved, ...outcome.slice(1)], [moved, ...leave.slice(1)]], { retired: true }]);
  // A record that cannot say, or an answer that is not this attempt's, keeps the home.
  for (const not of [{ status: "unknown" }, { status: "not_admitted", attempt_key: "another" }, { status: "not_admitted", intent_sha256: "1".repeat(64) },
    { status: "admitted" }, { status: "admitted", admission: { ...admission, team_id: "other:acme.example" } }, { status: "admitted", admission: { ...admission, certificate_id: "" } }]) {
    const kept = retire(h, asked, { env, answer: says(not) });
    assert.deepEqual([kept.ran, kept.meta.reason], [[outcome], "seat_admission_unsettled"], JSON.stringify(not));
  }
  const held = retire(h, asked, { env, answer: () => ({ status: 1, json: { error: { code: "seat_binding_unavailable", message: "the seat home is held" } } }) });
  assert.equal(held.meta.reason, "seat_admission_unsettled");
  assert.match(held.warning, /the seat home is held.*home is kept/);
  // None of those touched the invitation the start wrote for the seat.
  assert.equal(existsSync(invitation), true);
  // Not admitted: no member to remove, the home goes, and that invitation with it.
  const refused = retire(h, asked, { env, answer: says({ status: "not_admitted", code: "name_taken" }) });
  assert.deepEqual([refused.ran, refused.meta], [[outcome], { retired: true }]);
  assert.equal(existsSync(invitation), false);
  // One whose invitation is already gone retires the same.
  assert.deepEqual(retire(h, asked, { env, answer: says({ status: "not_admitted" }) }).meta, { retired: true });
  // A hosted seat no act started is asked nothing, as before.
  const ordinary = retire(h, asked, { env: { OATS_SETTINGS: "{}" } });
  assert.deepEqual([ordinary.ran, ordinary.meta], [[], { retired: false, reason: "seat_admission_unsettled" }]);
  // A program's seat, which nobody else undoes, is settled as one that an act started.
  const program = retire(h, asked, { env: { OATS_SETTINGS: "{}" }, program: true, answer: says({ status: "admitted", admission }) });
  assert.deepEqual([program.ran, program.meta], [[outcome, leave], { retired: true }]);
  // An intent that is not the bytes the receipt pins runs nothing.
  writeFileSync(intent, "{}");
  const changed = retire(h, asked, { env });
  assert.deepEqual([changed.ran, changed.meta.reason], [[], "seat_admission_unreadable"]);
});

test("an admission whose outcome is not known, or not the receipt's, keeps the home", (t) => {
  const h = home(t);
  const intended = withStep(startedSeat(h, "import"), "admit", { state: "intended", attempt_key: "k", intent: { path: "/i", sha256: "0".repeat(64) } });
  // With no founder home and no key holder, there is no admitter on this computer to ask.
  const alone = retire(h, intended, { env: { OATS_SETTINGS: "{}" } });
  assert.deepEqual([alone.ran, alone.meta.reason], [[], "seat_admission_unsettled"]);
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
    // Supply a fresh worktree branch so the preserved branch cannot decide
    // whether the same instance name is available.
    const replacement = cli(f, ["spawn", "dev", "--name", basename(spawned.home), "--branch", "agents/replacement", "--no-launch", "--json"]);
    assert.equal(replacement.status === 0, !kept, `${replacement.stdout}${replacement.stderr}`);
    if (kept) {
      assert.equal(existsSync(key), true);
    } else {
      assert.equal(JSON.parse(replacement.stdout).result.home, spawned.home);
      assert.equal(existsSync(key), false, "the replacement does not inherit the old key");
    }
  }
});

test("a retire makes no recovery copy for what the client keeps beside the seat, and one for a reply that the bridge could not send", () => {
  for (const [purpose, path, copied] of [
    ["counts", [`${SEAT_HOME}-local`, "counted-threads.json"], false],
    ["unsent", [".aweb-stream", "unsent", "a-mail.a-message.md"], true],
  ]) {
    const capability = hookCapability("");
    capability["acme.hook"].manifest.retirement = RETIREMENT;
    const f = fixture({ capabilities: capability });
    const spawned = spawn(f, purpose);
    write(join(spawned.home, ...path), "{}\n");
    const retired = cli(f, ["retire", basename(spawned.home), "--json"]);
    assert.equal(retired.status, 0, `${retired.stdout}${retired.stderr}`);
    assert.equal(existsSync(spawned.home), false);
    assert.equal(pathsNamed(recoveryRootOf(spawned.home), path.at(-1)).length > 0, copied, `${path.join("/")}: ${retired.stdout}`);
    assert.equal("workRecovery" in JSON.parse(retired.stdout), copied, retired.stdout);
  }
});

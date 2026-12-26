import "../scripts/test-file-tmpdir.mjs";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { deliverTo, relaunchPermanentRun, retirePermanentRun, startPermanentRun } from "../oats-package/capabilities/aweb-messaging/lib/permanent-run.mjs";

// The hook's side of the exchange with the native owner, whose answers are given here: what it asks, what it
// records and what it says. The owner's own rules are tested on the real service
// (cli/go/aweb/cmd/aweb/permanent_run_test.go), both together in the installed journey.
const client = realpathSync(process.execPath);
const sha256 = createHash("sha256").update(readFileSync(client)).digest("hex");
const binding = {
  organization: "fixture.test", team_id: "crew:fixture.test", name: "resident", soul: "fixture",
  owner_did_aw: "did:aw:owner", address: "fixture.test/resident", did_aw: "did:aw:resident",
  definition_commit: "first", registry_url: "https://registry.fixture.test", service_url: "https://fixture.test/api",
};
const grants = ["9d076508-4290-4b70-8e26-ff9018c18cb6", "0437ece1-b44d-4ce1-8a9d-0c4a7bd48882"];
const scopes = ["mail.read", "mail.send", "chat.read", "chat.send", "events.read", "coord.read", "coord.write", "presence.write", "contacts.read", "contacts.write"];

function runtime(t) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), "permanent-run-")));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  mkdirSync(join(home, "runtime"), { mode: 0o700 });
  return join(home, "runtime");
}
/** A native owner that answers `answer(input)`, and what it was asked; `wakes` are the wake service's own calls. */
function owner(answer, wake = { status: 0 }) {
  const asked = [], wakes = [];
  return { asked, wakes, run(argv, options) {
    if (argv[1] === "wake") { wakes.push(argv.slice(1)); return wake; }
    const input = JSON.parse(options.input);
    asked.push({ args: argv.slice(1), input });
    return answer(input);
  } };
}
const ready = (grant_id, applied = binding) => (input) => ({ status: 0, json: { status: "ready", run_id: input.run_id, grant_id, grant_home: input.grant_home, scopes, binding: applied } });
const spawnOf = (home, origins = {}) => ({
  env: { OATS_INSTANCE_HOME: home }, settings: { permanent_run: binding, client_path: client, client_sha256: sha256 },
  origins: Object.fromEntries(Object.keys(binding).map((key) => [`/permanent_run/${key}`, { kind: "host", at: "aweb spawn --permanent", ...origins }])),
});
function started(home) {
  const receipts = [], native = owner(ready(grants[0]));
  const result = startPermanentRun({ ...spawnOf(home), publish: (r) => receipts.push(r), run: native.run });
  return { receipts, native, result };
}

test("a first start publishes what it asks for before it asks, and then the grant it has", (t) => {
  const home = runtime(t);
  const { receipts, native, result } = started(home);
  assert.deepEqual(result, { ok: true, env: { AWEB_STANDING_CLIENT: client, AWEB_STANDING_IDENTITY_HOME: join(home, ".aweb-permanent-grant") } });
  assert.equal(receipts.length, 2);
  assert.equal(receipts[0].grant_id, undefined);
  assert.deepEqual(native.asked, [{ args: ["id", "permanent-run", "start", "--request-json", "-", "--json"],
    input: { binding, run_id: receipts[0].run_id, runtime_home: home, grant_home: receipts[0].grant_home } }]);
  assert.deepEqual(receipts[1], { ...receipts[0], grant_id: grants[0] });
  // Its mail reaches it as any other agent's: by the wake service, with the grant's home.
  const { env: { AWEB_STANDING_IDENTITY_HOME: grantHome } } = result;
  const registered = ["wake", "register", "--home", home, "--identity-home", grantHome, "--delivery", "session", "--json"];
  assert.deepEqual(native.wakes, [registered]);

  // Claude and pi hold the stream themselves, so the wake service is not asked: two would deliver twice.
  for (const [harness, launches] of [["claude", /--plugin-dir .*aweb-channel-standing@inline$/], ["pi", /^--extension .*pi-extension/]]) {
    const own = deliverTo({ OATS_HARNESS: harness }, { path: client, sha256 }, home, grantHome, () => assert.fail("nothing is run"));
    assert.deepEqual([own.ok, own.env.AWEB_STANDING_IDENTITY_HOME, own.env.AWEB_DELIVERY], [true, grantHome, "channel"]);
    assert.match(own.launch[harness], launches);
  }
  // A run that no mail would reach does not start.
  const deaf = deliverTo({}, { path: client, sha256 }, home, grantHome, owner(null, { status: 2, json: { error: { message: "the reason" } } }).run);
  assert.equal(deaf.ok, false);
  assert.match(deaf.message, /no mail would reach it: the reason$/);

  // A selection without every host origin never reaches the native owner.
  let effects = 0;
  assert.equal(startPermanentRun({ ...spawnOf(home, { kind: "soul" }), publish: () => effects++, run: () => effects++ }).ok, false);
  assert.equal(effects, 0);
});

test("a later start takes a new run and grant, under the file as it is applied now, and a preview takes none", (t) => {
  const home = runtime(t), { receipts: [, last] } = started(home);
  const env = { OATS_INSTANCE_HOME: home };
  const contribution = { env: { AWEB_STANDING_CLIENT: client, AWEB_STANDING_IDENTITY_HOME: last.grant_home } };
  assert.deepEqual(relaunchPermanentRun({ ...env, OATS_LAUNCH_PREVIEW: "1" }, last, () => assert.fail("a preview asked the native owner")), { ok: true, ...contribution });

  const applied = { ...binding, definition_commit: "second" };
  const native = owner(ready(grants[1], applied));
  const { meta, ...answer } = relaunchPermanentRun(env, last, native.run);
  assert.deepEqual(answer, { ok: true, ...contribution });
  assert.notEqual(meta.run_id, last.run_id);
  // Off the wake service before the grant that it holds ends, and on it again with the new one.
  assert.deepEqual(native.wakes.map((w) => w[1]), ["deregister", "register"]);
  assert.deepEqual(meta, { ...last, binding: applied, run_id: native.asked[0].input.run_id, grant_id: grants[1] });

  // An app of the team's that the run does without is said, at every start.
  const without = owner((input) => ({ ...ready(grants[1], applied)(input), stderr: "a log line\nThis run goes on without calendar.\n" }));
  assert.equal(relaunchPermanentRun(env, last, without.run).warning, "This run goes on without calendar.");

  // The service does not answer: the grant and the run before, and the person is told.
  const kept = relaunchPermanentRun(env, meta, owner((input) => ({ status: 0, json: { status: "kept", run_id: meta.run_id, grant_id: meta.grant_id,
    grant_home: input.grant_home, scopes, binding: applied, reason: "503" } })).run);
  assert.deepEqual(kept.meta, meta);
  assert.match(kept.warning, /goes on under the grant of its last run, because its service does not answer: 503/);

  // Refused: in the native owner's own words.
  const refused = relaunchPermanentRun(env, meta, owner(() => ({ status: 1, json: { error: { code: "x", message: "You are signed out." } } })).run);
  assert.deepEqual(refused, { ok: false, code: "permanent_run_unavailable", message: "You are signed out." });
  // An answer about another agent, or a home that is not the receipt's, starts nothing.
  assert.equal(relaunchPermanentRun(env, meta, owner(ready(grants[1], { ...applied, did_aw: "did:aw:other" })).run).ok, false);
  assert.equal(relaunchPermanentRun({ OATS_INSTANCE_HOME: join(home, "..") }, meta, () => assert.fail("a crossed home reached the native owner")).ok, false);
});

test("a retire releases the home's runs, and says what the native owner did not confirm", (t) => {
  const home = runtime(t), { receipts: [intent, minted] } = started(home);
  const retire = (receipt, answer) => {
    const native = owner(() => answer);
    return { out: retirePermanentRun({ OATS_INSTANCE_HOME: home }, receipt, native.run), asked: native.asked };
  };
  const revoked = { status: "revoked", run_id: minted.run_id, grant_id: grants[0] };
  const ok = retire(minted, { status: 0, json: revoked });
  assert.equal(ok.out.meta.retired, true);
  assert.deepEqual(ok.asked, [{ args: ["id", "permanent-run", "release", "--request-json", "-", "--json"],
    input: { binding, run_id: minted.run_id, runtime_home: home, grant_id: grants[0] } }]);
  // A home of the form before this one is released the same way.
  assert.equal(retire({ ...minted, v: 1 }, { status: 0, json: revoked }).out.meta.retired, true);
  for (const answer of [
    { status: 1 },
    { status: 0, json: { ...revoked, grant_id: minted.run_id } },
    { status: 0, json: { ...revoked, run_id: grants[1] } },
    { status: 0, json: { status: "absent", run_id: minted.run_id } },
  ]) assert.equal(retire(minted, answer).out.meta.retired, false);
  assert.match(retire(minted, { status: 1, json: { error: { message: "You are signed out." } } }).out.warning, /You are signed out\. The home is kept\./);
  // Interrupted before its grant was confirmed: none was found, or the one it made is ended.
  assert.equal(retire(intent, { status: 0, json: { status: "absent", run_id: minted.run_id } }).out.meta.retired, true);
  assert.equal(retire(intent, { status: 0, json: revoked }).out.meta.retired, true);
  // One that the wake service keeps is not released, and its home stays.
  const woken = owner(() => assert.fail("released while it is still registered"), { status: 1, json: { error: { message: "the reason" } } });
  assert.match(retirePermanentRun({ OATS_INSTANCE_HOME: home }, minted, woken.run).warning, /still registered for wakes, and its home is kept: the reason/);
  // A receipt for another home is never released.
  const crossed = retire({ ...minted, runtime_home: join(home, "..") }, { status: 0, json: revoked });
  assert.deepEqual([crossed.out.meta.retired, crossed.asked.length], [false, 0]);
});

// The harness starts without the channel that it is given, and the agent runs and hears nothing.
test("a start whose harness would be given a channel that is not there is refused before anything has begun", async (t) => {
  const home = runtime(t), { receipts: [, last] } = started(home);
  const capability = fileURLToPath(new URL("../oats-package/capabilities/aweb-messaging", import.meta.url)), copy = join(home, "..", "capability");
  cpSync(join(capability, "lib"), join(copy, "lib"), { recursive: true });
  const { relaunchPermanentRun: relaunch } = await import(pathToFileURL(join(copy, "lib/permanent-run.mjs")).href);
  const preview = (harness) => relaunch({ OATS_INSTANCE_HOME: home, OATS_HARNESS: harness, OATS_LAUNCH_PREVIEW: "1" }, last, () => assert.fail("the native owner was asked"));
  for (const [harness, file] of [["claude", "plugin/.mcp.json"], ["pi", "pi-extension/index.js"]]) {
    const refused = preview(harness);
    assert.deepEqual([refused.ok, refused.code], [false, "channel_missing"], harness);
    assert.ok(refused.message.includes(join(copy, file)), refused.message);
    cpSync(join(capability, file.split("/")[0]), join(copy, file.split("/")[0]), { recursive: true });
    assert.equal(preview(harness).ok, true, harness);
  }
  assert.equal(preview("codex").ok, true);
});

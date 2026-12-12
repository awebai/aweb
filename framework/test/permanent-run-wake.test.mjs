import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { closeSync, mkdirSync, mkdtempSync, openSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { retireCleanupAdmission } from "../lib/retire-admission.mjs";
import {
  allowPermanentRelease, confirmPermanentWakeStop, permanentWakeRegistration, readyPermanentWake,
} from "../oats-package/capabilities/aweb-messaging/lib/permanent-run-wake.mjs";

const registration = permanentWakeRegistration({
  runtime_home: "/disposal/agents/resident/instances/current",
  grant_home: "/disposal/agents/resident/instances/current/.aweb-permanent-grant",
  binding: { team_id: "crew:fixture.test" },
  run_id: "0437ece1-b44d-4ce1-8a9d-0c4a7bd48882",
  grant_id: "9d076508-4290-4b70-8e26-ff9018c18cb6",
});
const tuple = registration.permanent_receiver;
const at = "2026-12-12T19:20:00Z";
const receiver = {
  registration: { ...registration, registered_at: at },
  generation: 3,
  owner_id: "verified-disposable-broker",
};
const ready = { status: "ready", ...tuple, managed_receiver: receiver };
const joined = {
  version: 1, scope: "captured-managed-worker", receiver, managed_joined: true,
  completed_at: at, accepted_input_disposition: "not_certified",
};

test("wake readiness requires the exact scoped managed receiver", () => {
  assert.equal(readyPermanentWake(ready, registration), receiver);
  assert.equal(readyPermanentWake({ status: "pending", ...tuple }, registration), null);
  const changes = [
    { permanent_receiver: { ...tuple, run_id: "old-run" } },
    { permanent_receiver: { ...tuple, grant_id: "old-grant" } },
    { home: "/another-home" },
    { runtime_delivery: "native-pi" },
    { presence_identities: [{ identity_home: "/somewhere" }] },
    ...[{ team_id: "other:fixture.test" }, { event_classes: ["mail", "chat"] }, { controls: true }].map(
      (patch) => ({ receive_identities: [{ ...registration.receive_identities[0], ...patch }] }),
    ),
  ];
  for (const patch of changes) {
    const crossed = { ...receiver, registration: { ...receiver.registration, ...patch } };
    assert.equal(readyPermanentWake({ ...ready, managed_receiver: crossed }, registration), null);
  }
});

test("release requires an authorized exact terminal wake result", () => {
  assert.equal(allowPermanentRelease({ status: "not_admitted", ...tuple }, registration), true);
  assert.equal(allowPermanentRelease({ status: "joined", ...tuple, managed_stop: joined }, registration), true);
  for (const answer of [
    null, ready, { status: "pending", ...tuple }, { status: "missing", ...tuple },
    { status: "not_admitted", ...tuple, grant_id: "crossed" },
    { status: "joined", ...tuple, managed_stop: { ...joined, managed_joined: false } },
    { status: "joined", ...tuple, managed_stop: { ...joined, completed_at: "" } },
  ]) {
    assert.equal(allowPermanentRelease(answer, registration), false);
  }
});

test("a direct stop joins only the freshly captured complete receiver", () => {
  assert.equal(confirmPermanentWakeStop(joined, registration, receiver), true);
  for (const patch of [{ generation: 4 }, { owner_id: "replacement" }]) {
    assert.equal(confirmPermanentWakeStop({ ...joined, receiver: { ...receiver, ...patch } }, registration, receiver), false);
  }
});

test("retirement refuses crossed or missing wake evidence in surviving launch records", (t) => {
  const home = realpathSync(mkdtempSync(join(tmpdir(), "permanent-wake-admission-")));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const cap = "aweb.messaging";
  const run = { kind: "permanent-run", v: 1, ...tuple, wake_state_dir: join(home, "broker") };
  const live = { repo: home, work: "directory", instance: "resident", capabilityRuntime: [{ id: cap }], capabilityMeta: { [cap]: run } };
  const marker = { cleanup: { ...live, version: 1, outstanding: { hooks: [cap], git: [] } } };
  const instance = join(home, "instance.json");
  writeFileSync(join(home, ".oats-rollback-incomplete.json"), JSON.stringify(marker));
  const admit = () => retireCleanupAdmission(home, "resident", {}, () => ({ is: "directory" }));

  writeFileSync(instance, JSON.stringify(live));
  assert.deepEqual(admit().meta.capabilityMeta[cap], run);
  for (const receipt of [{ ...run, wake_state_dir: join(home, "crossed") }, { ...run, wake_state_dir: undefined }, undefined]) {
    writeFileSync(instance, JSON.stringify({ ...live, capabilityMeta: { [cap]: receipt } }));
    assert.throws(admit, { code: "E_UNIDENTIFIED_INSTANCE_HOME", message: /wake run receipts do not agree/ });
  }
  for (const receipt of [run, { ...run, wake_state_dir: join(home, "crossed") }, { ...run, wake_state_dir: undefined }]) {
    writeFileSync(instance, JSON.stringify({ ...live, work: undefined, capabilityMeta: { [cap]: receipt } }));
    if (receipt === run) {
      assert.deepEqual(admit().meta.capabilityMeta[cap], run);
    } else {
      assert.throws(admit, { code: "E_UNIDENTIFIED_INSTANCE_HOME", message: /wake run receipts do not agree/ });
    }
  }
  writeFileSync(instance, JSON.stringify({ modules: [] }));
  assert.deepEqual(admit().meta.capabilityMeta[cap], run);
});

test("wake-enabled launch commits its private store before mint and retirement uses that retained store", (t) => {
  const home = realpathSync(mkdtempSync(join(tmpdir(), "permanent-wake-receipt-")));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  for (const name of ["runtime", "store", "other-store"]) mkdirSync(join(home, name), { mode: 0o700 });
  const ownerFile = join(home, "owner");
  writeFileSync(ownerFile, "fixture only", { mode: 0o600 });
  const fd = openSync(ownerFile, "r");
  t.after(() => closeSync(fd));
  const module = new URL("../oats-package/capabilities/aweb-messaging/lib/permanent-run.mjs", import.meta.url).href;
  const script = `
    import assert from "node:assert/strict";
    import { createHash } from "node:crypto";
    import { chmodSync, readFileSync } from "node:fs";
    import { join } from "node:path";
    import { startPermanentRun, retirePermanentRun } from ${JSON.stringify(module)};
    const home = process.argv[1];
    const store = join(home, "store");
    const runtime = join(home, "runtime");
    const binding = {
      organization: "fixture.test", team_id: "crew:fixture.test", name: "resident", soul: "fixture",
      owner_did_aw: "did:aw:owner", address: "fixture.test/resident", did_aw: "did:aw:resident",
      definition_commit: "definition", registry_url: "https://registry.fixture.test", service_url: "https://fixture.test/api",
    };
    const client = process.execPath;
    const env = { OATS_INSTANCE_HOME: runtime, OATS_TEST_PERMANENT_WAKE_STATE_DIR: store };
    const receipts = [];
    let registration;
    const grantId = "9d076508-4290-4b70-8e26-ff9018c18cb6";
    const launch = {
      env,
      settings: { permanent_run: binding, client_path: client, client_sha256: createHash("sha256").update(readFileSync(client)).digest("hex") },
      origins: Object.fromEntries(Object.keys(binding).map((key) => [
        "/permanent_run/" + key, { kind: "host", at: "aweb spawn --permanent" },
      ])),
    };
    const result = startPermanentRun({
      ...launch,
      publish: (receipt) => receipts.push(receipt),
      run(argv, options) {
        const input = JSON.parse(options.input);
        assert.equal(Object.hasOwn(input, "wake_state_dir"), false);
        if (argv[3] === "mint") {
          assert.equal(options.ownerFD, 5);
          assert.equal(receipts.length, 1);
          assert.equal(receipts[0].wake_state_dir, store);
          assert.equal(receipts[0].run_id, input.run_id);
          assert.equal(receipts[0].grant_id, undefined);
          return { status: 0, json: { status: "ready", run_id: input.run_id, grant_id: grantId,
            grant_home: input.grant_home, scopes: ["mail.read", "mail.send", "events.read"] } };
        }
        assert.deepEqual(argv.slice(1), ["wake", "register", "--registration-json", "-", "--state-dir", store, "--json"]);
        assert.equal(options.ownerFD, null);
        assert.equal(receipts.length, 2);
        assert.deepEqual(receipts[1], { ...receipts[0], grant_id: grantId });
        registration = input;
        return { status: 0, json: { status: "ready", ...input.permanent_receiver,
          managed_receiver: { registration: { ...input, registered_at: "2026-12-12T19:20:00Z" },
            generation: 3, owner_id: "fixture-broker" } } };
      },
    });
    assert.equal(result.ok, true, result.message);
    assert.deepEqual(Object.keys(result.env).sort(), ["AWEB_DELIVERY", "AWEB_STANDING_CLIENT", "AWEB_STANDING_IDENTITY_HOME"]);
    const steps = [];
    const retireEnv = { ...env, OATS_TEST_PERMANENT_WAKE_STATE_DIR: join(home, "other-store") };
    const retired = retirePermanentRun(retireEnv, receipts[1], (argv, options) => {
      const input = JSON.parse(options.input);
      steps.push(argv[2]);
      if (argv[2] === "permanent-receiver") {
        assert.deepEqual(argv.slice(-3), ["--state-dir", store, "--json"]);
        assert.equal(options.ownerFD, null);
        return { status: 0, json: { status: "not_admitted", ...input.permanent_receiver } };
      }
      assert.equal(argv[3], "release");
      assert.equal(Object.hasOwn(input, "wake_state_dir"), false);
      return { status: 0, json: { status: "revoked", run_id: input.run_id, grant_id: input.grant_id } };
    });
    assert.equal(retired.meta.retired, true);
    assert.deepEqual(steps, ["permanent-receiver", "permanent-run"]);

    const interruptedReceipts = [];
    const startVerbs = [];
    const interrupted = startPermanentRun({
      ...launch,
      publish: (receipt) => interruptedReceipts.push(receipt),
      run(argv) {
        startVerbs.push(argv[3]);
        return { status: 1 };
      },
    });
    assert.equal(interrupted.ok, false);
    assert.deepEqual(startVerbs, ["mint"]);
    assert.equal(interruptedReceipts.length, 1);
    const [original] = interruptedReceipts;
    assert.equal(original.grant_id, undefined);
    const expectedQuery = { home: runtime, run_id: original.run_id };
    function retireInterrupted(broker, release, stopped) {
      const calls = [];
      const result = retirePermanentRun(retireEnv, original, (argv, options) => {
        const verb = argv[2];
        calls.push({ verb, args: argv.slice(1), input: JSON.parse(options.input), ownerFD: options.ownerFD });
        if (verb === "permanent-receiver") return broker;
        if (verb === "deregister") return stopped;
        return release;
      });
      assert.deepEqual(calls[0], {
        verb: "permanent-receiver",
        args: ["wake", "permanent-receiver", "--registration-json", "-", "--state-dir", store, "--json"],
        input: expectedQuery,
        ownerFD: null,
      });
      assert.equal(original.grant_id, undefined);
      return { result, calls };
    }
    const runId = original.run_id;
    const fenced = { status: "not_admitted", run_id: runId, grant_id: grantId };
    const sealed = { status: "sealed_not_admitted", run_id: runId };
    const revoked = { status: "revoked", run_id: runId, grant_id: grantId };
    const absent = { status: "absent", run_id: runId };
    const reply = (json) => ({ status: 0, json });
    for (const broker of [
      { status: 1 }, reply({ status: "pending", run_id: runId }), reply({ ...sealed, grant_id: grantId }),
      reply({ ...fenced, run_id: receipts[0].run_id }), reply({ ...fenced, grant_id: "malformed" }),
    ]) {
      const { result, calls } = retireInterrupted(broker, reply(revoked));
      assert.equal(result.meta.retired, false);
      assert.equal(calls.length, 1);
    }
    const releaseRequest = { binding, run_id: runId, runtime_home: runtime };
    for (const [broker, owner, expected, grant] of [
      [fenced, revoked, true, grantId],
      [fenced, absent, false, grantId],
      [fenced, { ...revoked, grant_id: receipts[0].run_id }, false, grantId],
      [sealed, absent, true, undefined],
      [sealed, revoked, false, undefined],
    ]) {
      const { result, calls } = retireInterrupted(reply(broker), reply(owner));
      assert.equal(result.meta.retired, expected);
      assert.deepEqual(calls[1], {
        verb: "permanent-run",
        args: ["id", "permanent-run", "release", "--request-json", "-", "--json"],
        input: { ...releaseRequest, ...(grant ? { grant_id: grant } : {}) },
        ownerFD: 5,
      });
      assert.equal(calls.length, 2);
    }
    assert.equal(retireInterrupted(reply(fenced), { status: 1 }).result.meta.retired, false);
    assert.equal(retireInterrupted(reply(fenced), reply(revoked)).result.meta.retired, true);

    const managed = {
      registration: { ...registration, permanent_receiver: { run_id: runId, grant_id: grantId }, registered_at: "2026-12-12T19:20:00Z" },
      generation: 9, owner_id: "captured-broker",
    };
    const stop = {
      version: 1, scope: "captured-managed-worker", receiver: managed, managed_joined: true,
      completed_at: "2026-12-12T19:21:00Z", accepted_input_disposition: "not_certified",
    };
    const found = reply({ ...fenced, status: "ready", managed_receiver: managed });
    const joined = retireInterrupted(found, reply(revoked), reply(stop));
    assert.equal(joined.result.meta.retired, true);
    assert.deepEqual(joined.calls.map(({ verb }) => verb), ["permanent-receiver", "deregister", "permanent-run"]);
    assert.deepEqual(joined.calls[1], {
      verb: "deregister",
      args: ["wake", "deregister", "--home", runtime, "--require-managed-stop", "--expect-registration", "-", "--state-dir", store, "--json"],
      input: managed,
      ownerFD: null,
    });
    const crossedStop = retireInterrupted(found, reply(revoked), reply({ ...stop, receiver: { ...managed, generation: 10 } }));
    assert.equal(crossedStop.result.meta.retired, false);
    assert.deepEqual(crossedStop.calls.map(({ verb }) => verb), ["permanent-receiver", "deregister"]);
    const replay = retireInterrupted(reply({ ...fenced, status: "joined", managed_stop: stop }), reply(revoked));
    assert.equal(replay.result.meta.retired, true);
    assert.deepEqual(replay.calls.map(({ verb }) => verb), ["permanent-receiver", "permanent-run"]);
    chmodSync(store, 0o755);
    let effects = 0;
    const refused = retirePermanentRun(retireEnv, receipts[1], () => { effects++; });
    assert.equal(refused.meta.retired, false);
    assert.equal(effects, 0);
  `;
  const result = spawnSync(process.execPath, ["--input-type=module", "--eval", script, home], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe", "ignore", "ignore", fd],
  });
  assert.equal(result.status, 0, result.stderr);
});

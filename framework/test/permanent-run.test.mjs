import "../scripts/test-file-tmpdir.mjs";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

// The caller runs in a child whose FD 5 is a connected socket, as the
// foreground kernel gives it the native owner.
test("a permanent run publishes its intent before mint and releases only its exact grant", (t) => {
  const home = realpathSync(mkdtempSync(join(tmpdir(), "permanent-run-")));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  mkdirSync(join(home, "runtime"), { mode: 0o700 });
  const module = new URL("../oats-package/capabilities/aweb-messaging/lib/permanent-run.mjs", import.meta.url).href;
  const script = `
    import assert from "node:assert/strict";
    import { createHash } from "node:crypto";
    import { readFileSync } from "node:fs";
    import { join } from "node:path";
    import { deliverTo, startPermanentRun, retirePermanentRun } from ${JSON.stringify(module)};
    const runtime = join(process.argv[1], "runtime");
    const binding = {
      organization: "fixture.test", team_id: "crew:fixture.test", name: "resident", soul: "fixture",
      owner_did_aw: "did:aw:owner", address: "fixture.test/resident", did_aw: "did:aw:resident",
      definition_commit: "definition", registry_url: "https://registry.fixture.test", service_url: "https://fixture.test/api",
    };
    const client = process.execPath;
    const sha256 = createHash("sha256").update(readFileSync(client)).digest("hex");
    const env = { OATS_INSTANCE_HOME: runtime };
    const grantId = "9d076508-4290-4b70-8e26-ff9018c18cb6";
    const launch = {
      env,
      settings: { permanent_run: binding, client_path: client, client_sha256: sha256 },
      origins: Object.fromEntries(Object.keys(binding).map((key) => [
        "/permanent_run/" + key, { kind: "host", at: "aweb spawn --permanent" },
      ])),
    };
    const receipts = [], wakes = [];
    let wakeAnswer = { status: 0 };
    const waking = (argv) => argv[1] === "wake" && (wakes.push(argv.slice(1)), wakeAnswer);
    const mint = {
      ...launch,
      publish: (receipt) => receipts.push(receipt),
      run(argv, options) {
        const woken = waking(argv);
        if (woken) return woken;
        assert.deepEqual(argv.slice(1), ["id", "permanent-run", "mint", "--request-json", "-", "--json"]);
        assert.equal(options.ownerFD, 5);
        const input = JSON.parse(options.input);
        assert.equal(receipts.length, 1);
        assert.equal(receipts[0].run_id, input.run_id);
        assert.equal(receipts[0].grant_id, undefined);
        return { status: 0, json: { status: "ready", run_id: input.run_id, grant_id: grantId,
          grant_home: input.grant_home, scopes: ["mail.read", "mail.send", "chat.read", "chat.send", "events.read"] },
          stderr: "Waiting for something.\\nThis run is without notes, an app of crew:fixture.test: it did not answer\\n" };
      },
    };
    const result = startPermanentRun(mint);
    assert.equal(result.ok, true, result.message);
    assert.equal(result.warning, "This run is without notes, an app of crew:fixture.test: it did not answer");
    // Its mail reaches it as any other agent's: by the wake service, with the grant's home.
    const grantHome = join(runtime, ".aweb-permanent-grant"), agentEnv = { AWEB_STANDING_CLIENT: client, AWEB_STANDING_IDENTITY_HOME: grantHome };
    assert.deepEqual([result.env, result.launch], [agentEnv, undefined]);
    assert.deepEqual(wakes.splice(0), [["wake", "register", "--home", runtime, "--identity-home", grantHome, "--delivery", "session", "--json"]]);
    // Claude and pi hold the stream themselves, so the wake service is not asked: two would deliver twice.
    for (const [harness, launches] of [["claude", /--plugin-dir .*aweb-channel-standing@inline$/], ["pi", /^--extension .*pi-extension/]]) {
      const own = deliverTo({ ...env, OATS_HARNESS: harness }, { path: client, sha256 }, runtime, grantHome, () => assert.fail("nothing is run"));
      assert.deepEqual([own.ok, own.env.AWEB_STANDING_IDENTITY_HOME, own.env.AWEB_DELIVERY], [true, grantHome, "channel"]);
      assert.match(own.launch[harness], launches);
    }
    // A run that no mail would reach does not start.
    wakeAnswer = { status: 2, json: { error: { code: "wake_binding_unverified", message: "the reason" } } };
    const deaf = deliverTo(env, { path: client, sha256 }, runtime, grantHome, waking);
    assert.equal(deaf.ok, false);
    assert.match(deaf.message, /no mail would reach it: the reason$/);
    wakeAnswer = { status: 0 };
    wakes.length = 0;
    assert.equal(receipts.length, 2);
    assert.deepEqual(receipts[1], { ...receipts[0], grant_id: grantId });
    assert.equal(Object.hasOwn(receipts[1], "wake_state_dir"), false);

    // A selection without every host origin never reaches the native owner.
    let effects = 0;
    const unselected = startPermanentRun({ ...launch, origins: {}, publish: () => effects++, run: () => effects++ });
    assert.equal(unselected.ok, false);
    assert.equal(effects, 0);

    const minted = receipts[1];
    const releaseRequest = { binding, run_id: minted.run_id, runtime_home: runtime, grant_id: grantId };
    function retire(receipt, answer) {
      const calls = [];
      const out = retirePermanentRun(env, receipt, (argv, options) => {
        const woken = waking(argv);
        if (woken) return woken;
        calls.push({ args: argv.slice(1), input: JSON.parse(options.input), ownerFD: options.ownerFD });
        return answer;
      });
      return { out, calls };
    }
    const revoked = { status: "revoked", run_id: minted.run_id, grant_id: grantId };
    const ok = retire(minted, { status: 0, json: revoked });
    assert.equal(ok.out.meta.retired, true);
    // It leaves the wake service before its grant ends; one that cannot leave is kept.
    assert.deepEqual(wakes.splice(0), [["wake", "deregister", "--home", runtime, "--json"]]);
    wakeAnswer = { status: 1 };
    const held = retire(minted, { status: 0, json: revoked });
    assert.deepEqual([held.out.meta.retired, held.calls], [false, []]);
    wakeAnswer = { status: 0 };
    assert.deepEqual(ok.calls, [{ args: ["id", "permanent-run", "release", "--request-json", "-", "--json"], input: releaseRequest, ownerFD: 5 }]);
    for (const answer of [
      { status: 1 },
      { status: 0, json: { ...revoked, grant_id: minted.run_id } },
      { status: 0, json: { ...revoked, run_id: "0437ece1-b44d-4ce1-8a9d-0c4a7bd48882" } },
      { status: 0, json: { status: "absent", run_id: minted.run_id } },
    ]) {
      assert.equal(retire(minted, answer).out.meta.retired, false);
    }
    // A run interrupted before its grant was confirmed: native either finds
    // no grant or revokes the one it minted for this exact run.
    assert.equal(retire(receipts[0], { status: 0, json: { status: "absent", run_id: minted.run_id } }).out.meta.retired, true);
    assert.equal(retire(receipts[0], { status: 0, json: revoked }).out.meta.retired, true);
    // A receipt for another home is never released.
    const crossed = retire({ ...minted, runtime_home: process.argv[1] }, { status: 0, json: revoked });
    assert.equal(crossed.out.meta.retired, false);
    assert.equal(crossed.calls.length, 0);
  `;
  const result = spawnSync(process.execPath, ["--input-type=module", "--eval", script, home], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe", "ignore", "ignore", "pipe"],
  });
  assert.equal(result.status, 0, result.stderr);
});

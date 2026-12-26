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
    import { startPermanentRun, retirePermanentRun } from ${JSON.stringify(module)};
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
    const receipts = [];
    const result = startPermanentRun({
      ...launch,
      publish: (receipt) => receipts.push(receipt),
      run(argv, options) {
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
    });
    assert.equal(result.ok, true, result.message);
    assert.equal(result.warning, "This run is without notes, an app of crew:fixture.test: it did not answer");
    assert.deepEqual(result.env, { AWEB_STANDING_CLIENT: client, AWEB_STANDING_IDENTITY_HOME: join(runtime, ".aweb-permanent-grant") });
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
        calls.push({ args: argv.slice(1), input: JSON.parse(options.input), ownerFD: options.ownerFD });
        return answer;
      });
      return { out, calls };
    }
    const revoked = { status: "revoked", run_id: minted.run_id, grant_id: grantId };
    const ok = retire(minted, { status: 0, json: revoked });
    assert.equal(ok.out.meta.retired, true);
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

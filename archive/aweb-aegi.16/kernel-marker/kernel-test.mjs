import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [tree, binary, variant] = process.argv.slice(2);
const { v2Deployment } = await import(join(tree, "framework/test/helpers/v2-deployment.mjs"));
const { usableCleanupDescriptor } = await import(join(tree, "framework/lib/retire-admission.mjs"));
const cleanups = [];
const findProbe = (home, retire = false) => spawnSync(binary, ["-test.v", "-test.run", "^TestReadKernelRetainedWakeMarker$"], {
  env: { ...process.env, AWEB_TEST_RETAINED_WAKE_HOME: home, AWEB_TEST_RETAINED_WAKE_RETIRE: retire ? "1" : "0" },
  encoding: "utf8",
});
const publisher = `
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { receiptPublisher } from ${JSON.stringify(join(tree, "framework/oats-package/capabilities/aweb-messaging/lib/receipt.mjs"))};
import { readSync, writeSync } from "node:fs";
const selected = JSON.parse(readFileSync(process.env.WAKE_MARKER_FIXTURE, "utf8"));
const home = process.env.OATS_INSTANCE_HOME;
const receipt = {
  kind: "permanent-run", v: 1, runtime_home: home, grant_home: join(home, ".aweb-permanent-grant"),
  wake_state_dir: selected.store, run_id: "00000000-0000-0000-0000-000000000001",
  client: { path: selected.binary, sha256: createHash("sha256").update(readFileSync(selected.binary)).digest("hex") },
  binding: { organization: "fixture.test", team_id: "crew:fixture.test", name: "resident", soul: "fixture",
    owner_did_aw: "did:aw:owner", address: "fixture.test/resident", did_aw: "did:aw:resident",
    definition_commit: "1111111111111111111111111111111111111111",
    registry_url: "https://registry.fixture.test", service_url: "https://fixture.test/api" },
};
const publish = receiptPublisher({
  write: (line) => writeSync(3, line),
  readAck() {
    const bytes = Buffer.alloc(1);
    let line = "";
    while (!line.endsWith("\\n")) {
      if (readSync(4, bytes, 0, 1, null) === 0) throw new Error("kernel did not acknowledge the receipt");
      line += bytes.toString();
    }
    return JSON.parse(line);
  },
});
publish(receipt);
if (process.env.OATS_INSTANCE === "with-grant") publish({ ...receipt, grant_id: "00000000-0000-0000-0000-000000000002" });
writeFileSync(join(selected.root, process.env.OATS_INSTANCE + ".in-progress.json"),
  readFileSync(join(home, ".oats-rollback-incomplete.json")));
console.log(JSON.stringify({ warning: "disposable broker unavailable" }));
process.exit(1);
`;
try {
  const fx = v2Deployment({
    t: { after(fn) { cleanups.push(fn); } },
    souls: { dev: { soul: { work: "directory", capabilities: { "aweb.messaging": { from: "here" } } } } },
    capabilities: {
      "aweb.messaging": {
        manifest: { hooks: { spawn: { command: "publish.mjs", required: true }, retire: "retire.mjs" }, spawnReceipt: true },
        files: { "publish.mjs": publisher, "retire.mjs": "process.exit(1);\n" },
      },
    },
  });
  const root = realpathSync(fx.root);
  const store = join(root, "wake");
  mkdirSync(store, { mode: 0o700 });
  const selection = join(root, "wake-fixture.json");
  writeFileSync(selection, JSON.stringify({ root, store, binary: realpathSync(binary) }), { mode: 0o600 });
  for (const name of ["with-grant", "without-grant"]) {
    const spawned = fx.cli(["spawn", "dev", "--name", name, "--no-launch", "--json"], {
      env: { WAKE_MARKER_FIXTURE: selection },
    });
    assert.equal(spawned.status, 1, spawned.stdout + spawned.stderr);
    assert.match(spawned.json().error.message, /disposable broker unavailable/);
    const home = join(root, "dev", "instances", name);
    const before = JSON.parse(readFileSync(join(root, name + ".in-progress.json"), "utf8"));
    const after = JSON.parse(readFileSync(join(home, ".oats-rollback-incomplete.json"), "utf8"));
    assert.equal(before.instance, name);
    assert.ok(before.inProgress.pid > 0);
    assert.equal(after.instance, name);
    assert.equal(Object.hasOwn(after, "inProgress"), false);
    assert.ok(usableCleanupDescriptor(after));
    assert.deepEqual(after.cleanup.outstanding.hooks, ["aweb.messaging"]);
    assert.deepEqual(after.cleanup.capabilityMeta, before.cleanup.capabilityMeta);
    const source = after.cleanup.capabilityMeta["aweb.messaging"];
    assert.equal(source.runtime_home, home);
    assert.equal(source.wake_state_dir, store);
    assert.equal(Object.hasOwn(source, "grant_id"), name === "with-grant");
    const stub = JSON.parse(readFileSync(join(home, "instance.json"), "utf8"));
    assert.equal(Object.hasOwn(stub, "capabilityMeta"), false);

    const retained = findProbe(home);
    assert.notEqual(retained.status, 0, retained.stdout + retained.stderr);
    assert.match(retained.stdout + retained.stderr, /kernel marker rejected: the permanent wake marker has no matching in-progress spawn/);
    console.log(`${name}: kernel retained the same receipt and outstanding hook; exact broker reader refused the cleanup marker`);

    const markerFile = join(home, ".oats-rollback-incomplete.json");
    if (variant === "corrected" && name === "with-grant") {
      const retry = findProbe(home, true);
      assert.equal(retry.status, 0, retry.stdout + retry.stderr);
      assert.match(retry.stdout, /kernel marker accepted/);
      console.log("with-grant: exact retirement reader accepts the kernel's retained cleanup descriptor");
      if (process.env.AWEB_TEST_COMPLETE_LIVE_RECORD === "1") {
        const liveFile = join(home, "instance.json");
        writeFileSync(liveFile, JSON.stringify({ ...stub, repo: after.cleanup.repo, work: after.cleanup.work, capabilityMeta: {} }));
        const crossed = findProbe(home, true);
        assert.notEqual(crossed.status, 0, "a complete live record missing its wake receipt must not defer to the marker");
        writeFileSync(liveFile, JSON.stringify(stub));
      }
      const malformed = structuredClone(after);
      malformed.cleanup.outstanding.hooks = [];
      writeFileSync(markerFile, JSON.stringify(malformed), { mode: 0o600 });
      const restricted = findProbe(home, true);
      assert.notEqual(restricted.status, 0, restricted.stdout + restricted.stderr);
      assert.match(restricted.stdout, /no valid retained messaging cleanup/);
      console.log("with-grant: retirement refuses a descriptor lacking the outstanding hook");
    }
    writeFileSync(markerFile, JSON.stringify(before), { mode: 0o600 });
    if (name === "with-grant") {
      const initial = findProbe(home);
      assert.equal(initial.status, 0, initial.stdout + initial.stderr);
      assert.match(initial.stdout, /kernel marker accepted/);
      console.log("with-grant: exact reader admits the original in-progress marker");
    }
  }
} finally {
  for (const cleanup of cleanups.reverse()) await cleanup();
}

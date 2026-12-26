import "../scripts/test-file-tmpdir.mjs";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { locatePermanentAgent, permanentSelection, verifyPermanentAgentDefinition, withPermanentSelectionOrigins } from "../lib/permanent-agent-definition.mjs";
import { prepareInstance } from "../lib/instance-resolution.mjs";
import { officialPackageCatalog } from "../lib/package-catalog.mjs";
import { resolvePackages, standalonePackages, writeLock } from "../lib/packages.mjs";
import { loadLocal } from "../lib/workspace.mjs";
import { standInCatalog } from "./helpers/framework-stand-in.mjs";
import { startPermanentRun } from "../oats-package/capabilities/aweb-messaging/lib/permanent-run.mjs";
import { fixtureBase, fixtureEnv } from "./helpers/host-fixture.mjs";
import { git } from "./helpers/v2-deployment.mjs";

const organization = "fixture.test";
const owner = "did:aw:3zNBZY6N2VcnyrbCk5EdUZj4DQcW";
const resident = "did:aw:BWHiJmEgtTdttwy9XCgAa";
const source = `# Qué revisión
organization: ${organization}
teams:
  admin: {}
  main:
    souls: [oats.framework/aweb-agent]
    permanent-agents:
      librarian:
        soul: oats.framework/aweb-agent
        owner: ${owner}
`;
const selection = { name: "librarian", team: "main", soul: "oats.framework/aweb-agent" };

function fixture(t) {
  const directory = fixtureBase("permanent-definition-");
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const file = join(directory, "aweb-org.yaml");
  writeFileSync(file, source);
  git(directory, "init", "-q");
  git(directory, "add", "aweb-org.yaml");
  git(directory, "commit", "-qm", "initial fixture");
  const commit = git(directory, "rev-parse", "HEAD");
  const binding = { organization, team_id: `main:${organization}`, name: selection.name, soul: selection.soul,
    address: `${organization}/librarian`, owner_did_aw: owner, did_aw: resident, definition_commit: commit };
  return { directory, file, commit, binding };
}

test("permanent selection uses the exact applied blob, team and owner", (t) => {
  const { directory, file, binding } = fixture(t);
  assert.equal(permanentSelection({ soul: selection.soul, team: selection.team }), undefined);
  assert.deepEqual(permanentSelection(selection), selection);
  assert.throws(() => permanentSelection({ ...selection, runtimeName: selection.name }), /--name cannot/);
  assert.throws(() => permanentSelection({ ...selection, team: undefined }), /explicit --team/);
  const declared = verifyPermanentAgentDefinition(file, selection, binding);
  assert.deepEqual(declared, locatePermanentAgent(file, selection));
  assert.equal(declared.owner, owner);
  assert.equal(declared.teamID, binding.team_id);
  for (const [key, changed] of Object.entries({
    organization: "wrong.test", team_id: `admin:${organization}`, name: "wrong", soul: "other-soul",
    address: `${organization}/other`, owner_did_aw: resident, did_aw: owner,
  })) {
    assert.throws(() => verifyPermanentAgentDefinition(file, selection, { ...binding, [key]: changed }), /verified permanent identity/);
  }
  assert.throws(() => verifyPermanentAgentDefinition(file, selection, { ...binding, definition_commit: null }), /no definition commit/);
  assert.throws(() => verifyPermanentAgentDefinition(file, selection, { ...binding, definition_commit: "a".repeat(40) }), /exact Git object/);

  // A replacement Git ref and a matching changed checkout are insufficient.
  writeFileSync(file, source.replace(owner, resident));
  git(directory, "add", "aweb-org.yaml");
  git(directory, "commit", "-qm", "changed owner");
  const changedCommit = git(directory, "rev-parse", "HEAD");
  git(directory, "replace", binding.definition_commit, changedCommit);
  assert.throws(() => verifyPermanentAgentDefinition(file, selection, { ...binding, owner_did_aw: resident, did_aw: owner }), /differs from the applied one.*aweb org plan.*aweb org apply/);
});

test("explicit wrong permanent selection refuses before any local seat can start", (t) => {
  const { directory } = fixture(t);
  const launcher = fileURLToPath(new URL("../aweb-framework", import.meta.url));
  const env = fixtureEnv(directory);
  for (const [args, code] of [
    [[selection.soul, "--team", "main", "--permanent", "missing"], "E_PERMANENT_AGENT_UNAVAILABLE"],
    [[selection.soul, "--team", "main", "--permanent", "librarian", "--name", "different"], "E_BAD_ARGS"],
    [["other-soul", "--team", "main", "--permanent", "librarian"], "E_PERMANENT_AGENT_UNAVAILABLE"],
    [[selection.soul, "--team", "main", "--permanent", "librarian", "--no-launch"], "E_BAD_ARGS"],
    [[selection.soul, "--team", "main", "--permanent", "librarian"], "E_PERMANENT_AGENT_UNAVAILABLE"],
  ]) {
    const answer = spawnSync(process.execPath, [launcher, "spawn", ...args, "--json"], { cwd: directory, env, encoding: "utf8" });
    assert.notEqual(answer.status, 0, answer.stdout + answer.stderr);
    assert.equal(JSON.parse(answer.stdout).error.code, code);
    assert.equal(existsSync(join(directory, "agents")), false);
  }
});

test("provider settings cannot substitute for the explicit permanent selection", (t) => {
  const { directory, binding } = fixture(t);
  const supplied = { ...binding, registry_url: "https://registry.fixture.test", service_url: "https://service.fixture.test/api" };
  const origins = Object.fromEntries(Object.keys(supplied).map((key) => [`/permanent_run/${key}`, {
    kind: "host",
    at: "oats-local.yaml#/settings/aweb.messaging",
  }]));
  const answer = startPermanentRun({
    env: { OATS_INSTANCE_HOME: directory }, settings: { permanent_run: supplied }, origins,
    publish: () => assert.fail("unverified settings cannot publish a mint intent"),
  });
  assert.equal(answer.ok, false);
  assert.equal(answer.code, "permanent_run_unavailable");
});

test("explicit permanent selection annotates real frozen package provenance for the hook", async (t) => {
  const { directory, binding } = fixture(t);
  const previousCatalog = process.env.OATS_PACKAGE_CATALOG;
  process.env.OATS_PACKAGE_CATALOG = standInCatalog(t);
  t.after(() => {
    if (previousCatalog === undefined) delete process.env.OATS_PACKAGE_CATALOG;
    else process.env.OATS_PACKAGE_CATALOG = previousCatalog;
  });
  const catalog = officialPackageCatalog();
  const remoteOptions = { cacheDir: join(directory, "package-cache") };
  const { lock } = await resolvePackages(standalonePackages(catalog), { catalog, remoteOptions });
  writeLock(directory, lock);
  const messaging = "aweb.messaging";
  const supplied = { ...binding, registry_url: "https://registry.fixture.test", service_url: "https://service.fixture.test/api" };
  const { local } = loadLocal(directory);
  const { resolution } = await prepareInstance(directory, selection.soul, {
    spawn: { team: selection.team }, remoteOptions,
    local: { ...local, settings: { [messaging]: {
      permanent_run: supplied, client_path: "/fixture/aweb", client_sha256: "a".repeat(64),
    } } },
  });
  const original = resolution.payloadOrigins[messaging];
  const before = JSON.stringify(resolution);
  assert.ok(Object.isFrozen(resolution) && Object.isFrozen(resolution.payloadOrigins));
  assert.ok(Object.isFrozen(original) && Object.isFrozen(original["/permanent_run/organization"]));
  const selected = withPermanentSelectionOrigins(resolution, messaging);
  assert.equal(JSON.stringify(resolution), before);
  assert.notEqual(selected, resolution);
  assert.ok(Object.isFrozen(selected) && Object.isFrozen(selected.payloadOrigins));
  assert.ok(Object.isFrozen(selected.payloadOrigins[messaging]));
  assert.equal(original["/client_path"].kind, "host");
  assert.equal(selected.payloads, resolution.payloads);
  assert.equal(selected.revision, resolution.revision);
  for (const [key, value] of Object.entries(original)) {
    const origin = selected.payloadOrigins[messaging][key];
    if (key.startsWith("/permanent_run/") && value.kind === "host") {
      assert.deepEqual(origin, { ...value, at: "aweb spawn --permanent" });
      assert.ok(Object.isFrozen(origin));
    } else {
      assert.equal(origin, value);
    }
  }
  const refused = startPermanentRun({
    env: { OATS_INSTANCE_HOME: directory }, settings: resolution.payloads[messaging], origins: original,
    publish: () => assert.fail("operator settings cannot reach mint"),
  });
  assert.equal(refused.code, "permanent_run_unavailable");
});

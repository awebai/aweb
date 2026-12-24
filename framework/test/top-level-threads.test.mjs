import "../scripts/test-file-tmpdir.mjs";
// Feature top-level-threads (task-h13-06): a soul says whether its agents may hold top-level threads with
// the person, `threads: { topLevel: true | false }` in its soul.yaml (lib/top-level-threads.mjs); a soul
// without the key says nothing (not known). The kernel records the value in the home at spawn, only when
// the soul has the key; `oats instance upgrade --members` (`aweb refresh`) writes the soul's value whenever
// the record is not it, or takes the record away when the soul has no key; a `status --json` instance row
// says the record.
//
// What is pinned here:
// - the schema: true, false, `{}` and absent are valid; any other value, and any other key under
//   `threads:`, are refused as every bad soul key is, at a path that names the soul and the key, and a
//   spawn of that soul says the file and the key;
// - spawn: instance.json records `topLevelThreads`, true or false, from a spawned soul that has the key,
//   and nothing from one without it (`{}` or no block);
// - status: a row says the record's boolean; a home with no record (a soul without the key, or a home
//   spawned before the feature) or a record that is not a boolean has no `topLevelThreads` key: not known,
//   never false; the text roster does not change;
// - the souls answer: `topLevelThreads`, the soul's value, on a soul that has the key, absent otherwise;
// - upgrade --members: the record follows the moved soul (on, off, and away when the key goes), is
//   written for a home without it when nothing else moves (a member soul and a package soul), is no change
//   when it is right, never appears for a soul without the key, and an undo restores it, a missing record
//   included.
//
// Feature thread-stays (task-d13-35): `threads: { stays: true | false }`, recorded as `threadStays`, goes by
// the same rules, beside `topLevel` and without it. The last tests pin it.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { v2Deployment, git } from "./helpers/v2-deployment.mjs";
import { packageRepo } from "./helpers/package-repo.mjs";
import { briefingCore } from "./helpers/briefing-core.mjs";
import { contentDigest } from "../lib/remote.mjs";
import { writeLock } from "../lib/packages.mjs";
import { planUpgrade, applyUpgrade } from "../lib/instance-upgrade.mjs";
import { validateSoul } from "../lib/workspace.mjs";
import { KERNEL_FEATURES } from "../lib/kernel-features.mjs";
import { THREAD_STAYS_FEATURE, TOP_LEVEL_THREADS_FEATURE, declaredTopLevelThreads, recordedTopLevelThreads, soulHoldsTopLevelThreads, threadStays, topLevelThreadsRow, withTopLevelThreads } from "../lib/top-level-threads.mjs";

const json = (p) => JSON.parse(readFileSync(p, "utf8"));
function okResult(r, what) {
  assert.equal(r.status, 0, `${what}: ${r.stdout}${r.stderr}`);
  const j = JSON.parse(r.stdout.trim());
  assert.equal(j.ok, true, `${what}: ${r.stdout}`);
  return j.result;
}
/** status --json answers its document bare, not in an envelope: the row of `name`. */
function statusRow(fx, name) {
  const r = fx.cli(["status", "--json"]);
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout).agents.flatMap((a) => a.instances).find((i) => i.instance === name);
}
const SOUL = { schemaVersion: 2, name: "coord", description: "x", work: "directory" };

test("the feature is listed; a soul says true or false only with the key; a record is a boolean or nothing", () => {
  assert.equal(TOP_LEVEL_THREADS_FEATURE, "top-level-threads");
  assert.ok(KERNEL_FEATURES.includes(TOP_LEVEL_THREADS_FEATURE));
  assert.equal(soulHoldsTopLevelThreads({ threads: { topLevel: true } }), true);
  assert.equal(declaredTopLevelThreads({ threads: { topLevel: true } }), true);
  assert.equal(declaredTopLevelThreads({ threads: { topLevel: false } }), false);
  for (const definition of [undefined, null, {}, { threads: {} }, { threads: { topLevel: false } }, { threads: { topLevel: "true" } }, { threads: true }]) {
    assert.equal(soulHoldsTopLevelThreads(definition), false, JSON.stringify(definition));
  }
  for (const definition of [undefined, null, {}, { threads: {} }, { threads: { topLevel: "true" } }, { threads: true }, { threads: null }]) {
    assert.equal(declaredTopLevelThreads(definition), null, JSON.stringify(definition));
  }
  assert.equal(recordedTopLevelThreads({ topLevelThreads: true }), true);
  assert.equal(recordedTopLevelThreads({ topLevelThreads: false }), false);
  for (const meta of [undefined, null, {}, { topLevelThreads: "true" }, { topLevelThreads: 1 }, { topLevelThreads: null }]) {
    assert.equal(recordedTopLevelThreads(meta), null, JSON.stringify(meta));
    assert.deepEqual(topLevelThreadsRow(meta), {}, JSON.stringify(meta));
  }
  assert.deepEqual(topLevelThreadsRow({ topLevelThreads: false }), { topLevelThreads: false });
  assert.deepEqual(withTopLevelThreads({ a: 1 }, true), { a: 1, topLevelThreads: true });
  assert.deepEqual(withTopLevelThreads({ a: 1, topLevelThreads: true }, false), { a: 1, topLevelThreads: false });
  assert.deepEqual(withTopLevelThreads({ a: 1, topLevelThreads: true }, null), { a: 1 });
});

test("soul.yaml threads: true, false, {} and absent are valid; any other value or key is refused at its path", () => {
  for (const threads of [{ topLevel: true }, { topLevel: false }, {}, undefined]) {
    assert.deepEqual(validateSoul(threads === undefined ? SOUL : { ...SOUL, threads }), [], JSON.stringify(threads));
  }
  const problems = (threads) => validateSoul({ ...SOUL, threads });
  assert.deepEqual(problems({ topLevel: "yes" }), [{ path: "/threads/topLevel", message: "expected boolean, got string" }]);
  assert.deepEqual(problems({ topLevel: null }), [{ path: "/threads/topLevel", message: "expected boolean, got null" }]);
  for (const threads of [{ stays: true }, { stays: false }, { topLevel: true, stays: true }]) assert.deepEqual(problems(threads), [], JSON.stringify(threads));
  assert.deepEqual(problems({ stays: "yes" }), [{ path: "/threads/stays", message: "expected boolean, got string" }]);
  assert.deepEqual(problems({ topLevel: true, parent: "x" }), [{ path: "/threads/parent", message: "unknown property \"parent\"" }]);
  assert.deepEqual(problems(true), [{ path: "/threads", message: "expected object, got boolean" }]);
  assert.deepEqual(problems(null), [{ path: "/threads", message: "expected object, got null" }]);
});

test("a soul with a bad threads value is not listed or spawned; the problem names the soul and the key", (t) => {
  const fx = v2Deployment({ t, souls: { odd: { soul: { threads: { topLevel: "yes" } } }, extra: { soul: { threads: { topLevel: true, parent: "x" } } }, dev: {} } });
  const souls = okResult(fx.cli(["souls", "--json"]), "souls");
  for (const [name, key] of [["odd", "topLevel"], ["extra", "parent"]]) {
    assert.equal(souls.souls.some((s) => s.name === name), false, `${name} is not listed`);
    const problem = souls.problems.find((p) => JSON.stringify(p).includes(`souls/${name}/soul.yaml`));
    assert.ok(problem, JSON.stringify(souls.problems));
    assert.match(problem.path, new RegExp(`^souls/${name}/soul\\.yaml#/threads/${key}$`), JSON.stringify(problem));
    const spawn = fx.cli(["spawn", name, "--purpose", "x", "--no-launch", "--json"]);
    assert.notEqual(spawn.status, 0, `${name} is not spawned`);
    assert.match(spawn.stdout, new RegExp(`souls/${name}/soul\\.yaml#/threads/${key}`), `${name}: the refusal names the soul and the key: ${spawn.stdout}`);
  }
});

test("spawn records the value of a soul with the key, and nothing without it; a status row says the record; the souls answer says the soul's", (t) => {
  const fx = v2Deployment({ t, souls: { coord: { soul: { threads: { topLevel: true } } }, plain: { soul: { threads: { topLevel: false } } }, empty: { soul: { threads: {} } }, dev: {} } });
  const rows = Object.fromEntries(okResult(fx.cli(["souls", "--json"]), "souls").souls.map((s) => [s.name, s]));
  assert.equal(rows.coord.topLevelThreads, true);
  assert.equal(rows.plain.topLevelThreads, false);
  for (const name of ["empty", "dev"]) assert.equal(Object.hasOwn(rows[name], "topLevelThreads"), false, name);

  const spawned = {};
  for (const [soul, expected] of [["coord", true], ["plain", false], ["empty", undefined], ["dev", undefined]]) {
    const result = okResult(fx.cli(["spawn", soul, "--purpose", "t", "--no-launch", "--json"]), `spawn ${soul}`);
    spawned[soul] = result;
    const meta = json(join(result.home, "instance.json"));
    assert.equal(meta.topLevelThreads, expected, `${soul}: recorded`);
    assert.equal(Object.hasOwn(meta, "topLevelThreads"), expected !== undefined, `${soul}: a record only for a soul with the key`);
    const row = statusRow(fx, result.instance);
    assert.equal(row.topLevelThreads, expected, soul);
    assert.equal(Object.hasOwn(row, "topLevelThreads"), expected !== undefined, `${soul}: not known, never false`);
  }
  // A home without the record (spawned before the feature), or with one that is not a boolean, has no
  // `topLevelThreads` on its row: not known, never false.
  const plainMeta = join(spawned.plain.home, "instance.json");
  const { topLevelThreads: _dropped, ...unrecorded } = json(plainMeta);
  for (const record of [unrecorded, { ...unrecorded, topLevelThreads: "true" }, { ...unrecorded, topLevelThreads: 1 }, { ...unrecorded, topLevelThreads: null }]) {
    writeFileSync(plainMeta, JSON.stringify(record));
    const row = statusRow(fx, spawned.plain.instance);
    assert.equal(Object.hasOwn(row, "topLevelThreads"), false, JSON.stringify(record.topLevelThreads));
  }
  // The text roster does not change.
  const text = fx.cli(["status"]);
  assert.equal(text.status, 0, text.stderr);
  assert.doesNotMatch(text.stdout, /top-?level|topLevel/i);
});

const CORE_PACKAGE = {
  "core-package/oats-package.json": { json: { package: "acme.core", version: "1.0.0", capabilities: ["capabilities/oats.core"] } },
  "core-package/capabilities/oats.core/oats.json": { json: { capability: "oats.core", ...briefingCore()["oats.core"].manifest, description: "Fixture core: the work briefing alone" } },
  ...Object.fromEntries(Object.entries(briefingCore()["oats.core"].files).map(([rel, text]) => ["core-package/capabilities/oats.core/" + rel, text])),
};
const devSoul = (extra = {}) => ({ schemaVersion: 2, name: "dev", description: "dev fixture soul.", work: "directory", capabilities: { "oats.core": { from: "package" } }, ...extra });

/** The members-upgrade fixture of test/instance-upgrade-members.test.mjs: one `dev` soul, its core from a package. */
function memberFixture(t) {
  const fx = v2Deployment({ t, souls: { dev: { soul: { work: "directory", capabilities: { "oats.core": { from: "package" } } } } }, files: CORE_PACKAGE });
  fx.commit({ "oats-workspace.yaml": { yaml: { schemaVersion: 2, name: "fixture", members: [fx.ref], defaults: { knowledge: "none", messaging: "none", tasks: "none" }, packages: { "acme.core": `git:${fx.key}@main` } } } });
  const commit = git(fx.member, "rev-parse", "HEAD");
  writeLock(fx.dep, { lockfileVersion: 3, packages: { "acme.core": { source: `git:${fx.key}@main`, url: fx.ref, path: "core-package", version: "1.0.0", commit, integrity: contentDigest(join(fx.member, "core-package")), capabilities: ["oats.core"] } } });
  return fx;
}
async function plan(fx, opts, name = "seat") {
  return fx.inEnv(() => planUpgrade(fx.dep, fx.root, name, { remoteOptions: fx.remoteOptions, ...opts }));
}
async function upgrade(fx, opts, key, name = "seat") {
  const planned = await plan(fx, opts, name);
  const receipt = await fx.inEnv(() => applyUpgrade(fx.dep, fx.root, name, { remoteOptions: fx.remoteOptions, ...opts, planRevision: planned.planRevision, idempotencyKey: key }));
  assert.equal(receipt.status, "complete", key);
  return planned;
}
const dropRecord = (home) => { const file = join(home, "instance.json"); const { topLevelThreads: _dropped, ...rest } = json(file); writeFileSync(file, JSON.stringify(rest, null, 2)); };

test("instance upgrade --members: the record follows the moved soul, on, off and away; an undo restores it; a soul without the key has none", async (t) => {
  const fx = memberFixture(t);
  const { home } = await fx.spawn("dev", { name: "seat", noLaunch: true });
  const record = () => json(join(home, "instance.json"));
  const unknown = (what) => {
    assert.equal(Object.hasOwn(record(), "topLevelThreads"), false, `${what}: no record`);
    assert.equal(Object.hasOwn(statusRow(fx, "seat"), "topLevelThreads"), false, `${what}: no key in the row`);
  };
  unknown("a soul with no threads block, spawned");

  // A refresh of a soul with no block (its body moved) writes no record.
  fx.commit({ "souls/dev/AGENTS.md": "# Dev, before the key\n" });
  const before = await upgrade(fx, { members: true }, "no-key");
  assert.equal(before.soul.moved, true);
  assert.equal(Object.hasOwn(before, "topLevelThreads"), false);
  unknown("a soul with no threads block, refreshed");
  assert.equal(Object.hasOwn(await plan(fx, { members: true }), "topLevelThreads"), false, "and nothing to change");

  fx.commit({ "souls/dev/soul.yaml": { yaml: devSoul({ threads: { topLevel: true } }) } });
  const on = await upgrade(fx, { members: true }, "on");
  assert.equal(on.soul.moved, true);
  assert.deepEqual(on.topLevelThreads, { from: null, to: true });
  assert.equal(record().topLevelThreads, true, "the refreshed soul's value");
  assert.equal(statusRow(fx, "seat").topLevelThreads, true);

  const undo = await upgrade(fx, { undo: true }, "undo-on");
  assert.deepEqual(undo.topLevelThreads, { from: true, to: null });
  unknown("the undo restores the previous home's lack of a record");

  await upgrade(fx, { members: true }, "on-again");
  assert.equal(record().topLevelThreads, true);
  fx.commit({ "souls/dev/soul.yaml": { yaml: devSoul({ threads: { topLevel: false } }) } });
  const off = await upgrade(fx, { members: true }, "off");
  assert.deepEqual(off.topLevelThreads, { from: true, to: false });
  assert.equal(record().topLevelThreads, false, "a soul that no longer declares it");
  assert.equal(statusRow(fx, "seat").topLevelThreads, false);

  // A move that leaves the soul's threads alone is no change of the record.
  fx.commit({ "souls/dev/AGENTS.md": "# Dev, the body moved\n" });
  const body = await upgrade(fx, { members: true }, "body-only");
  assert.equal(body.soul.moved, true);
  assert.equal(Object.hasOwn(body, "topLevelThreads"), false);
  assert.equal(record().topLevelThreads, false, "kept");

  // A soul that drops the key says nothing any more: the record goes.
  fx.commit({ "souls/dev/soul.yaml": { yaml: devSoul() } });
  const away = await upgrade(fx, { members: true }, "away");
  assert.deepEqual(away.topLevelThreads, { from: false, to: null });
  unknown("a soul that dropped the key");
});

test("instance upgrade --members: a home without the record gets it when nothing else moves; then it is current; an undo takes it away again", async (t) => {
  const fx = memberFixture(t);
  fx.commit({ "souls/dev/soul.yaml": { yaml: devSoul({ threads: { topLevel: true } }) } });
  const { home } = await fx.spawn("dev", { name: "seat", noLaunch: true });
  const record = () => json(join(home, "instance.json"));
  dropRecord(home);
  assert.equal(Object.hasOwn(statusRow(fx, "seat"), "topLevelThreads"), false, "not known");

  // Without --members nothing decides the record.
  assert.equal(Object.hasOwn(await plan(fx, {}), "topLevelThreads"), false);
  const write = await upgrade(fx, { members: true }, "write");
  assert.equal(write.soul.moved, false, "the soul did not move");
  assert.deepEqual(write.modules, []);
  assert.deepEqual(write.topLevelThreads, { from: null, to: true }, "the record alone is the change");
  assert.equal(record().topLevelThreads, true);
  assert.equal(statusRow(fx, "seat").topLevelThreads, true);

  const again = await plan(fx, { members: true });
  assert.equal(Object.hasOwn(again, "topLevelThreads"), false, "current: nothing to change");

  const undo = await upgrade(fx, { undo: true }, "undo-write");
  assert.deepEqual(undo.topLevelThreads, { from: true, to: null });
  assert.equal(Object.hasOwn(record(), "topLevelThreads"), false, "the previous home had no record");
});

test("instance upgrade --members: a package soul's record is its soul's at the recorded commit", async (t) => {
  const pkg = packageRepo({ souls: { keeper: { soul: { threads: { topLevel: true, stays: true } } }, quiet: {} } });
  t.after(pkg.cleanup);
  const fx = v2Deployment({ t, name: "acme", workspace: { packages: { "acme.pkg": `${pkg.ref}@v1.0.0` } } });
  okResult(fx.cli(["sync", "--json"]), "sync");
  const spawned = okResult(fx.cli(["spawn", "acme.pkg/keeper", "--purpose", "k", "--no-launch", "--json"]), "spawn keeper");
  assert.equal(json(join(spawned.home, "instance.json")).topLevelThreads, true);
  dropRecord(spawned.home);
  const planned = okResult(fx.cli(["instance", "upgrade", spawned.instance, "--members", "--plan", "--json"]), "plan");
  assert.deepEqual(planned.topLevelThreads, { from: null, to: true });
  const text = fx.cli(["instance", "upgrade", spawned.instance, "--members", "--plan"]);
  assert.match(text.stdout, /\n {2}top-level threads: not recorded → true\n/);
  okResult(fx.cli(["instance", "upgrade", spawned.instance, "--members", "--plan-revision", planned.planRevision, "--idempotency-key", "pkg", "--json"]), "apply");
  assert.equal(json(join(spawned.home, "instance.json")).topLevelThreads, true);
  assert.equal(statusRow(fx, spawned.instance).topLevelThreads, true);
  assert.equal(statusRow(fx, spawned.instance).threadStays, true, "kept: the soul at the recorded commit says it");

  // A package soul without the key: no record at spawn, and none from a refresh.
  const quiet = okResult(fx.cli(["spawn", "acme.pkg/quiet", "--purpose", "q", "--no-launch", "--json"]), "spawn quiet");
  assert.equal(Object.hasOwn(json(join(quiet.home, "instance.json")), "topLevelThreads"), false);
  const quietPlan = okResult(fx.cli(["instance", "upgrade", quiet.instance, "--members", "--plan", "--json"]), "plan quiet");
  assert.equal(Object.hasOwn(quietPlan, "topLevelThreads"), false);
  assert.equal(Object.hasOwn(statusRow(fx, quiet.instance), "topLevelThreads"), false);
});

test("thread-stays: the feature is listed; the soul's value, the record, the row and the write are a boolean or nothing", () => {
  assert.equal(THREAD_STAYS_FEATURE, "thread-stays");
  assert.ok(KERNEL_FEATURES.includes(THREAD_STAYS_FEATURE));
  for (const value of [true, false]) {
    assert.equal(threadStays.declared({ threads: { stays: value } }), value);
    assert.equal(threadStays.recorded({ threadStays: value }), value);
    assert.deepEqual(threadStays.row({ threadStays: value }), { threadStays: value });
    assert.deepEqual(threadStays.with({ a: 1, threadStays: !value }, value), { a: 1, threadStays: value });
  }
  for (const definition of [undefined, null, {}, { threads: null }, { threads: { topLevel: true } }, { threads: { stays: "true" } }]) assert.equal(threadStays.declared(definition), null, JSON.stringify(definition));
  for (const meta of [undefined, null, {}, { threadStays: "true" }, { threadStays: 1 }, { topLevelThreads: true }]) assert.deepEqual(threadStays.row(meta), {}, JSON.stringify(meta));
  assert.deepEqual(threadStays.with({ a: 1, threadStays: true }, null), { a: 1 });
});

test("thread-stays: a spawn records it only for a soul with the key, and a status row says the record's boolean", (t) => {
  const fx = v2Deployment({ t, souls: { coord: { soul: { threads: { topLevel: true, stays: true } } }, off: { soul: { threads: { stays: false } } }, dev: { soul: { threads: { topLevel: true } } } } });
  for (const [soul, stays, top] of [["coord", true, true], ["off", false, undefined], ["dev", undefined, true]]) {
    const { home, instance } = okResult(fx.cli(["spawn", soul, "--purpose", "t", "--no-launch", "--json"]), `spawn ${soul}`);
    for (const [what, holds] of [["record", json(join(home, "instance.json"))], ["row", statusRow(fx, instance)]]) {
      assert.equal(holds.threadStays, stays, `${soul}: ${what}`);
      assert.equal(Object.hasOwn(holds, "threadStays"), stays !== undefined, `${soul}: ${what}`);
      assert.equal(holds.topLevelThreads, top, `${soul}: ${what}`);
    }
    if (stays !== true) continue;
    const file = join(home, "instance.json");
    writeFileSync(file, JSON.stringify({ ...json(file), threadStays: "true" }));
    assert.equal(Object.hasOwn(statusRow(fx, instance), "threadStays"), false, "a record that is no boolean");
  }
});

test("thread-stays: instance upgrade --members writes the soul's value also when nothing else moves, an undo restores it, and it goes with the key", async (t) => {
  const fx = memberFixture(t);
  fx.commit({ "souls/dev/soul.yaml": { yaml: devSoul({ threads: { topLevel: true, stays: true } }) } });
  const { home } = await fx.spawn("dev", { name: "seat", noLaunch: true });
  const file = join(home, "instance.json"), record = () => json(file);
  const { threadStays: spawned, ...without } = record();
  assert.equal(spawned, true);
  writeFileSync(file, JSON.stringify(without, null, 2));

  const write = await upgrade(fx, { members: true }, "write");
  assert.equal(write.soul.moved, false);
  assert.deepEqual(write.threadStays, { from: null, to: true }, "the record alone is the change");
  assert.equal(Object.hasOwn(write, "topLevelThreads"), false, "the other record is right");
  assert.equal(record().threadStays, true);
  assert.equal(record().topLevelThreads, true, "kept");
  assert.equal(statusRow(fx, "seat").threadStays, true);
  assert.equal(Object.hasOwn(await plan(fx, { members: true }), "threadStays"), false, "current: nothing to change");

  const undo = await upgrade(fx, { undo: true }, "undo");
  assert.deepEqual(undo.threadStays, { from: true, to: null });
  assert.equal(Object.hasOwn(record(), "threadStays"), false);

  await upgrade(fx, { members: true }, "again");
  fx.commit({ "souls/dev/soul.yaml": { yaml: devSoul({ threads: { topLevel: true } }) } });
  const away = await upgrade(fx, { members: true }, "away");
  assert.deepEqual(away.threadStays, { from: true, to: null });
  assert.equal(Object.hasOwn(record(), "threadStays"), false);
  assert.equal(record().topLevelThreads, true);
});

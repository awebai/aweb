import "../scripts/test-file-tmpdir.mjs";
// Feature top-level-threads (task-h13-06): a soul says whether its agents may hold top-level threads with
// the person, `threads: { topLevel: true | false }` in its soul.yaml (lib/top-level-threads.mjs); a soul
// without the key says nothing (not known). The kernel records the value in the home at spawn, only when
// the soul has the key; a `status --json` instance row says the record.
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
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { v2Deployment } from "./helpers/v2-deployment.mjs";
import { validateSoul } from "../lib/workspace.mjs";
import { KERNEL_FEATURES } from "../lib/kernel-features.mjs";
import { TOP_LEVEL_THREADS_FEATURE, declaredTopLevelThreads, recordedTopLevelThreads, soulHoldsTopLevelThreads, topLevelThreadsRow, withTopLevelThreads } from "../lib/top-level-threads.mjs";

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

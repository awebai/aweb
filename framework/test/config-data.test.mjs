import test from "node:test";
import assert from "node:assert/strict";
import { Composer } from "yaml";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { isJsonSource, parseConfigData } from "../lib/config-data.mjs";
import { canonicalJson, decodeUtf8 } from "../lib/canonical-json.mjs";

test("portable YAML preserves nested map sequences, source references and pointer origins", () => {
  const source = `schemaVersion: 1
name: example
members:
  - source: git:github.com/example/project
    revision: main
imports:
  - source: git:github.com/publisher/experts
    soul: agents/research-expert
    revision: release/stable
    alias: research
    adoption:
      teams: { experts: platform }
knowledge:
  reads:
    - {store: public, node: research}
`;
  const parsed = parseConfigData(source, { origin: { kind: "fixture", path: "oats-workspace.yaml" } });
  assert.equal(parsed.value.members[0].revision, "main");
  assert.equal(parsed.value.imports[0].adoption.teams.experts, "platform");
  assert.equal(parsed.value.knowledge.reads[0].node, "research");
  assert.equal(Object.getPrototypeOf(parsed.value.imports[0]), null);
  assert.equal(parsed.origins["/imports/0/revision"].pointer, "/imports/0/revision");
  assert.equal(source.slice(...Object.values(parsed.origins["/imports/0/revision"].span)), "release/stable");
  assert.equal(parsed.integrity.format, "oats.bytes.v1");
});

test("JSON uses the shared strict reader and quoted YAML metacharacters remain data", () => {
  assert.equal(canonicalJson(parseConfigData('{"x":[1,true,null]}').value), '{"x":[1,true,null]}\n');
  const parsed = parseConfigData('a: "*alias"\nb: "&anchor"\n"<<": ordinary\ntext: |\n  first\n  second\n');
  assert.equal(parsed.value.a, "*alias");
  assert.equal(parsed.value.b, "&anchor");
  assert.equal(parsed.value["<<"], "ordinary");
  assert.equal(parsed.value.text, "first\nsecond\n");
  assert.throws(() => parseConfigData('{"a":1,"\\u0061":2}'), { code: "invalid-declaration" });
});

test("aliases, tags, duplicate/coercive keys, malformed indentation and multiple documents refuse", () => {
  for (const source of [
    'a: &shared [1]\nb: *shared\n',
    'a: *missing\n',
    'a: !!str 1\n',
    '<<: {x: 1}\n',
    'a: 1\na: 2\n',
    'a: 1\n"\\u0061": 2\n',
    '1: one\n',
    'a:\n  b: 1\n c: 2\n',
    '---\na: 1\n---\nb: 2\n',
    'a: .inf\n',
  ]) assert.throws(() => parseConfigData(source), { code: "invalid-declaration" }, source);
});

test("syntax budgets stop a wide YAML document before AST composition, without timing assertions", () => {
  const source = Array.from({ length: 256 }, (_, i) => `key${i}: ${i}`).join("\n");
  const next = Composer.prototype.next;
  let composed = 0;
  Composer.prototype.next = function* (...args) { composed++; yield* next.apply(this, args); };
  try { assert.throws(() => parseConfigData(source, { limits: { maxEntries: 8 } }), { code: "resource-limit" }); }
  finally { Composer.prototype.next = next; }
  assert.equal(composed, 0, "reject while consuming lexer tokens, before constructing a complete YAML AST");
});

test("portable documents enforce byte/depth/entry limits without reading input getters", () => {
  assert.throws(() => parseConfigData('a: 1', { limits: { maxBytes: 2 } }), { code: "resource-limit" });
  assert.throws(() => parseConfigData('a:\n  b:\n    c: 1\n', { limits: { maxDepth: 1 } }), { code: "resource-limit" });
  assert.throws(() => parseConfigData('a: [1, 2, 3]', { limits: { maxEntries: 3 } }), { code: "resource-limit" });
  const bytes = new Uint8Array(Buffer.from('a: 1'));
  let accessed = false;
  Object.defineProperty(bytes, "byteLength", { get() { accessed = true; return 0; } });
  assert.throws(() => parseConfigData(bytes, { limits: { maxBytes: 1 } }), { code: "resource-limit" });
  assert.equal(accessed, false);
});

const FIXTURE_DIRS = ["test/fixtures", "test/golden", "lib/launch-prompt-fixtures"];

function trackedDataFixtures() {
  const root = new URL("..", import.meta.url);
  const out = execFileSync("git", ["ls-files", "--", ...FIXTURE_DIRS], { cwd: root, encoding: "utf8" });
  return out.split("\n").filter((file) => /\.(ya?ml|json)$/.test(file))
    .map((file) => ({ file, bytes: readFileSync(new URL(file, root)) }));
}

test("without keyOrder every existing fixture decodes to exactly {value, origins, integrity}", () => {
  const fixtures = trackedDataFixtures();
  assert.ok(fixtures.length > 20, "the fixture inventory is not empty");
  let decoded = 0;
  for (const { file, bytes } of fixtures) {
    let plain;
    try { plain = parseConfigData(bytes, { origin: { kind: "fixture", path: file } }); }
    catch (error) {
      const same = (other) => other.code === error.code && other.message === error.message;
      if (!isJsonSource(decodeUtf8(bytes))) {
        assert.throws(() => parseConfigData(bytes, { origin: { kind: "fixture", path: file }, keyOrder: true }), same, file);
      }
      continue;
    }
    decoded++;
    assert.deepEqual(Object.keys(plain), ["value", "origins", "integrity"], file);
    if (!isJsonSource(decodeUtf8(bytes))) {
      const ordered = parseConfigData(bytes, { origin: { kind: "fixture", path: file }, keyOrder: true });
      assert.deepEqual(Object.keys(ordered), ["value", "origins", "integrity", "keyOrder"], file);
      assert.deepEqual(ordered.value, plain.value, file);
      assert.deepEqual(ordered.origins, plain.origins, file);
      assert.deepEqual(ordered.integrity, plain.integrity, file);
    }
  }
  assert.ok(decoded > 20, "most fixtures decode");
});

test("keyOrder lists each mapping's keys in document order under escaped JSON pointers", () => {
  const source = `"10": {}\n"2": {}\na/b: {x~y: 1, z: 2}\nadmin:\n  - {k2: 1, k1: 2}\nlist: [1, 2]\n`;
  const parsed = parseConfigData(source, { format: "yaml", keyOrder: true });
  // Plain enumeration moves integer-like keys first; keyOrder keeps the document's order.
  assert.deepEqual(Object.keys(parsed.value), ["2", "10", "a/b", "admin", "list"]);
  assert.equal(Object.getPrototypeOf(parsed.keyOrder), null);
  assert.deepEqual({ ...parsed.keyOrder }, {
    "": ["10", "2", "a/b", "admin", "list"],
    "/10": [],
    "/2": [],
    "/a~1b": ["x~y", "z"],
    "/admin/0": ["k2", "k1"],
  });
  assert.ok(Object.hasOwn(parsed.origins, "/a~1b/x~0y"), "keyOrder keys are the same pointers as origins");
});

test("keyOrder is YAML only: a JSON document is refused, never reordered", () => {
  for (const options of [{ keyOrder: true }, { format: "json", keyOrder: true }]) {
    assert.throws(() => parseConfigData('{"10":1,"2":2}', options),
      (error) => error.code === "invalid-declaration" && /keyOrder/.test(error.message));
  }
});

test("keyOrder adds no entry budget: a document over the limit fails the same way with it", () => {
  const source = "a: {b: 1, c: 2, d: 3}\n";
  const limits = { maxEntries: 3 };
  const expected = (error) => error.code === "resource-limit";
  assert.throws(() => parseConfigData(source, { format: "yaml", limits }), expected);
  assert.throws(() => parseConfigData(source, { format: "yaml", limits, keyOrder: true }), expected);
});

test("keyOrder must be a boolean", () => {
  for (const keyOrder of ["yes", 1]) {
    assert.throws(() => parseConfigData("a: 1\n", { keyOrder }),
      (error) => error.code === "invalid-declaration" && /keyOrder/.test(error.message));
  }
});

test("an invalid YAML document fails identically with and without keyOrder", () => {
  const cases = ["a: 1\na: 2\n", "a: &x 1\nb: *x\n", "a: !tag 1\n", "a: 1\n---\nb: 2\n", "a: [1, 2\n"];
  for (const source of cases) {
    let expected;
    try { parseConfigData(source, { format: "yaml" }); } catch (error) { expected = error; }
    assert.ok(expected, source);
    assert.throws(() => parseConfigData(source, { format: "yaml", keyOrder: true }),
      (error) => error.code === expected.code && error.message === expected.message, source);
  }
});

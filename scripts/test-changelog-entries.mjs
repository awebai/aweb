// Changelog entries (scripts/changelog-entries.mjs): every entry under
// changelog/ is one list item, and `collect` moves two entries under
// CHANGELOG.md's Unreleased and removes their files, all or nothing.
// Node builtins only: node scripts/test-changelog-entries.mjs
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { checkEntry, collectInto, entriesDir, journalPath, journalProblem, listEntryFiles, lockPath, main } from "./changelog-entries.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const SCRIPT = fileURLToPath(new URL("./changelog-entries.mjs", import.meta.url));

const CHANGELOG = [
  "# Changelog",
  "",
  "## Unreleased",
  "",
  "- An entry already here,",
  "  over two lines.",
  "",
  "### Breaking changes",
  "",
  "- A breaking change.",
  "",
  "## v1.0.0",
  "",
  "- Released.",
  "",
].join("\n");

function tree(t, entries) {
  const root = mkdtempSync(join(tmpdir(), "changelog-entries-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  writeFileSync(join(root, "CHANGELOG.md"), CHANGELOG);
  if (entries) {
    mkdirSync(entriesDir(root), { recursive: true });
    for (const [name, text] of Object.entries(entries)) writeFileSync(join(entriesDir(root), name), text);
  }
  return root;
}

const quiet = () => {};

test("every entry under changelog/ is one list item", () => {
  for (const file of listEntryFiles(ROOT)) {
    assert.ok(file.regular, `changelog/${file.name} is not a regular file`);
    assert.deepEqual(checkEntry(file.name, readFileSync(file.path, "utf8")), [], `changelog/${file.name} (docs/contributing.md, "Changelog entries", has the rules)`);
  }
});

test("checkEntry accepts one list item, its further lines indented", () => {
  assert.deepEqual(checkEntry("991-one-fix.md", "- One fix,\n  its second line.\n\n  A second paragraph of the same item.\n"), []);
  assert.deepEqual(checkEntry("aweb-adzj-35-entries.md", "\n- Leading and trailing blank lines are fine.\n\n"), []);
});

test("checkEntry refuses what is not one list item", () => {
  assert.match(checkEntry("Bad Name.md", "- x\n").join(), /file name must match/);
  assert.match(checkEntry("1-empty.md", "\n\n").join(), /empty/);
  assert.match(checkEntry("1-no-bullet.md", "Just text.\n").join(), /starts with "- "/);
  assert.match(checkEntry("1-two-items.md", "- One.\n- Two.\n").join(), /line 2: .*second item/);
  assert.match(checkEntry("1-heading.md", "- One.\n## Added\n").join(), /line 2:/);
  assert.match(checkEntry("1-unindented.md", "- One,\nnot indented.\n").join(), /line 2:/);
});

test("collect moves two entries to the top of Unreleased and removes their files", (t) => {
  const first = "- From the first head,\n  over two lines.\n";
  const second = "- From the second head.\n";
  const root = tree(t, { "20-second.md": second, "10-first.md": first });
  assert.equal(main(["collect", "--root", root], { out: quiet, err: quiet }), 0);
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), [
    "# Changelog",
    "",
    "## Unreleased",
    "",
    "- From the first head,",
    "  over two lines.",
    "- From the second head.",
    "- An entry already here,",
    "  over two lines.",
    "",
    "### Breaking changes",
    "",
    "- A breaking change.",
    "",
    "## v1.0.0",
    "",
    "- Released.",
    "",
  ].join("\n"));
  assert.equal(existsSync(join(root, "changelog")), false, "the emptied directory is removed");
});

test("two heads' entries with the same first line stay two items", (t) => {
  const root = tree(t, {
    "1-holder.md": "- For older deployments,\n  the holder says so.\n",
    "2-start.md": "- For older deployments,\n  the start waits less.\n",
  });
  assert.equal(main(["collect", "--root", root], { out: quiet, err: quiet }), 0);
  const text = readFileSync(join(root, "CHANGELOG.md"), "utf8");
  assert.ok(text.includes("- For older deployments,\n  the holder says so.\n- For older deployments,\n  the start waits less.\n"), text);
});

test("collect is all or nothing: one bad entry and nothing is written or removed", (t) => {
  const root = tree(t, { "1-good.md": "- Good.\n", "2-bad.md": "- One.\n- Two.\n" });
  const errors = [];
  assert.equal(main(["collect", "--root", root], { out: quiet, err: (line) => errors.push(line) }), 2);
  assert.match(errors.join("\n"), /nothing was written or removed.*2-bad\.md: line 2:/s);
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), CHANGELOG);
  assert.ok(existsSync(join(entriesDir(root), "1-good.md")));
});

const TWO = { "1-first.md": "- First.\n", "2-second.md": "- Second,\n  over two lines.\n" };
const COLLECTED = CHANGELOG.replace("## Unreleased\n\n", "## Unreleased\n\n- First.\n- Second,\n  over two lines.\n");

function assertCollectedOnce(root) {
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), COLLECTED);
  assert.equal(existsSync(entriesDir(root)), false, "the entry files and their directory are removed");
  assert.equal(existsSync(journalPath(root)), false, "the record is removed");
  assert.deepEqual(readdirSync(root), ["CHANGELOG.md"], "nothing else is left in the tree");
}

test("a collect that cannot remove its files says so, and running it again finishes it, each entry once", (t) => {
  const root = tree(t, TWO);
  const dir = entriesDir(root);
  const errors = [];
  chmodSync(dir, 0o555);
  try {
    assert.equal(main(["collect", "--root", root], { out: quiet, err: (line) => errors.push(line) }), 2);
  } finally {
    chmodSync(dir, 0o755);
  }
  assert.match(errors.join("\n"), /2 entries moved .*cleanup failed.*run collect again/s);
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), COLLECTED);
  for (const [name, text] of Object.entries(TWO)) assert.equal(readFileSync(join(dir, name), "utf8"), text);
  assert.equal(main(["check", "--root", root], { out: quiet, err: quiet }), 2, "check refuses while a collect is unfinished");

  assert.equal(main(["collect", "--root", root], { out: quiet, err: quiet }), 0);
  assertCollectedOnce(root);
});

test("a collect that cannot write its record or the changelog changes nothing", (t) => {
  const root = tree(t, TWO);
  const errors = [];
  chmodSync(root, 0o555);
  try {
    assert.equal(main(["collect", "--root", root], { out: quiet, err: (line) => errors.push(line) }), 2);
  } finally {
    chmodSync(root, 0o755);
  }
  assert.match(errors.join("\n"), /refused: .*nothing was written or removed/);
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), CHANGELOG);
  for (const [name, text] of Object.entries(TWO)) assert.equal(readFileSync(join(entriesDir(root), name), "utf8"), text);
  assert.equal(existsSync(journalPath(root)), false);
});

// Stops the real command with SIGKILL at one file-system call: a test-only
// preload wraps that node:fs function; the script is unchanged.
function killedCollect(t, root, { fn, when, match }) {
  const preload = join(root, "..", `${root.split("/").at(-1)}-kill.mjs`);
  t.after(() => rmSync(preload, { force: true }));
  writeFileSync(preload, `import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
const real = fs[${JSON.stringify(fn)}];
fs[${JSON.stringify(fn)}] = function (...args) {
  const hit = args.some((arg) => String(arg).endsWith(${JSON.stringify(match)}));
  if (hit && ${JSON.stringify(when)} === "before") process.kill(process.pid, "SIGKILL");
  const result = real.apply(this, args);
  if (hit && ${JSON.stringify(when)} === "after") process.kill(process.pid, "SIGKILL");
  return result;
};
syncBuiltinESMExports();
`);
  const run = spawnSync(process.execPath, ["--import", pathToFileURL(preload).href, SCRIPT, "collect", "--root", root], { encoding: "utf8" });
  assert.equal(run.signal, "SIGKILL", `the collect was not stopped: ${run.status} ${run.stdout} ${run.stderr}`);
  // A killed collect leaves its lock, and the next collect refuses until the
  // operator, with no collect running, removes it.
  assert.ok(existsSync(lockPath(root)), "the killed collect's lock stays");
  const errors = [];
  assert.equal(main(["collect", "--root", root], { out: quiet, err: (line) => errors.push(line) }), 2);
  assert.match(errors.join("\n"), /\.changelog-collect\.lock is there/);
  rmSync(lockPath(root));
}

test("a second collect leaves a running one alone, and the first finishes each entry once", async (t) => {
  const root = tree(t, TWO);
  const paused = join(root, "..", `${root.split("/").at(-1)}-paused`);
  const go = join(root, "..", `${root.split("/").at(-1)}-go`);
  const preload = join(root, "..", `${root.split("/").at(-1)}-pause.mjs`);
  t.after(() => { for (const file of [paused, go, preload]) rmSync(file, { force: true }); });
  // Test-only: the first collect stops at its changelog rename until told to go on.
  writeFileSync(preload, `import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
const real = fs.renameSync;
const wait = new Int32Array(new SharedArrayBuffer(4));
fs.renameSync = function (...args) {
  if (String(args[1]).endsWith("/CHANGELOG.md")) {
    fs.writeFileSync(${JSON.stringify(paused)}, "");
    while (!fs.existsSync(${JSON.stringify(go)})) Atomics.wait(wait, 0, 0, 10);
  }
  return real.apply(this, args);
};
syncBuiltinESMExports();
`);
  const first = spawn(process.execPath, ["--import", pathToFileURL(preload).href, SCRIPT, "collect", "--root", root], { stdio: "ignore" });
  const exited = new Promise((done) => first.on("exit", (code, signal) => done({ code, signal })));
  t.after(() => first.kill("SIGKILL"));
  while (!existsSync(paused)) await new Promise((wake) => setTimeout(wake, 10));

  const errors = [];
  assert.equal(main(["collect", "--root", root], { out: quiet, err: (line) => errors.push(line) }), 2);
  assert.match(errors.join("\n"), /another collect is running/);
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), CHANGELOG, "the second collect changed nothing");
  assert.ok(existsSync(journalPath(root)) && existsSync(join(root, "CHANGELOG.md.tmp")), "the first collect's record and staging file are left alone");

  writeFileSync(go, "");
  assert.deepEqual(await exited, { code: 0, signal: null });
  assertCollectedOnce(root);
  assert.equal(main(["collect", "--root", root], { out: quiet, err: quiet }), 0);
  assertCollectedOnce(root);
});

test("a collect killed right after removing its first entry file is finished by the next one, each entry once", (t) => {
  const root = tree(t, TWO);
  killedCollect(t, root, { fn: "rmSync", when: "after", match: "/changelog/1-first.md" });
  assert.equal(existsSync(join(entriesDir(root), "1-first.md")), false, "the kill came after the first removal");
  assert.ok(existsSync(join(entriesDir(root), "2-second.md")));
  assert.equal(main(["collect", "--root", root], { out: quiet, err: quiet }), 0);
  assertCollectedOnce(root);
});

test("a collect killed before writing the changelog is started again by the next one, each entry once", (t) => {
  const root = tree(t, TWO);
  killedCollect(t, root, { fn: "renameSync", when: "before", match: "/CHANGELOG.md" });
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), CHANGELOG);
  assert.ok(existsSync(journalPath(root)), "the kill came after the record was written");
  assert.equal(main(["collect", "--root", root], { out: quiet, err: quiet }), 0);
  assertCollectedOnce(root);
});

test("a collect killed before writing the changelog leaves nothing behind once the next one runs, even with no entry left", (t) => {
  const root = tree(t, TWO);
  killedCollect(t, root, { fn: "renameSync", when: "before", match: "/CHANGELOG.md" });
  rmSync(entriesDir(root), { recursive: true });
  assert.equal(main(["collect", "--root", root], { out: quiet, err: quiet }), 0);
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), CHANGELOG);
  assert.deepEqual(readdirSync(root), ["CHANGELOG.md"], "the stopped collect's record and temporary file are removed");
});

test("a file collect did not create in its staging path is refused, never overwritten", (t) => {
  const root = tree(t, TWO);
  const draft = join(root, "CHANGELOG.md.tmp");
  writeFileSync(draft, "a draft\n");
  const errors = [];
  assert.equal(main(["check", "--root", root], { out: quiet, err: (line) => errors.push(line) }), 2);
  assert.match(errors.join("\n"), /CHANGELOG\.md\.tmp: /);
  assert.equal(main(["collect", "--root", root], { out: quiet, err: (line) => errors.push(line) }), 2);
  assert.match(errors.join("\n"), /CHANGELOG\.md\.tmp is in collect's way/);
  assert.equal(readFileSync(draft, "utf8"), "a draft\n");
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), CHANGELOG);
  for (const name of Object.keys(TWO)) assert.ok(existsSync(join(entriesDir(root), name)));
  assert.equal(existsSync(journalPath(root)), false);

  const foreign = join(root, ".changelog-collect.json.tmp");
  rmSync(draft);
  writeFileSync(foreign, "not a record\n");
  assert.equal(main(["collect", "--root", root], { out: quiet, err: (line) => errors.push(line) }), 2);
  assert.match(errors.join("\n"), /\.changelog-collect\.json\.tmp cannot be read/);
  assert.equal(readFileSync(foreign, "utf8"), "not a record\n");
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), CHANGELOG);
});

for (const withdrawn of [false, true]) {
  test(`a collect killed while writing its record is cleared by the next one${withdrawn ? ", even with no entry left" : ", each entry once"}`, (t) => {
    const root = tree(t, TWO);
    killedCollect(t, root, { fn: "renameSync", when: "before", match: "/.changelog-collect.json" });
    assert.ok(existsSync(join(root, ".changelog-collect.json.tmp")) && !existsSync(journalPath(root)), "the kill came before the record was in place");
    if (withdrawn) rmSync(entriesDir(root), { recursive: true });
    assert.equal(main(["collect", "--root", root], { out: quiet, err: quiet }), 0);
    if (!withdrawn) return assertCollectedOnce(root);
    assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), CHANGELOG);
    assert.deepEqual(readdirSync(root), ["CHANGELOG.md"]);
  });
}

test("finishing a collect checks every remaining entry file before removing any", (t) => {
  const root = tree(t, TWO);
  killedCollect(t, root, { fn: "renameSync", when: "after", match: "/CHANGELOG.md" });
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), COLLECTED);
  writeFileSync(join(entriesDir(root), "2-second.md"), "- Second, edited.\n");
  const errors = [];
  assert.equal(main(["collect", "--root", root], { out: quiet, err: (line) => errors.push(line) }), 2);
  assert.match(errors.join("\n"), /2-second\.md changed since it was collected.*nothing was removed/);
  assert.equal(readFileSync(join(entriesDir(root), "1-first.md"), "utf8"), TWO["1-first.md"], "the valid first file stays");
  assert.equal(readFileSync(join(entriesDir(root), "2-second.md"), "utf8"), "- Second, edited.\n");
  assert.ok(existsSync(journalPath(root)));
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), COLLECTED);
});

test("an unfinished collect whose changelog changed since is refused, and nothing changes", (t) => {
  const root = tree(t, TWO);
  killedCollect(t, root, { fn: "rmSync", when: "after", match: "/changelog/1-first.md" });
  const edited = `${readFileSync(join(root, "CHANGELOG.md"), "utf8")}\nAn edit.\n`;
  writeFileSync(join(root, "CHANGELOG.md"), edited);
  const errors = [];
  assert.equal(main(["collect", "--root", root], { out: quiet, err: (line) => errors.push(line) }), 2);
  assert.match(errors.join("\n"), /changed since/);
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), edited);
  assert.ok(existsSync(join(entriesDir(root), "2-second.md")) && existsSync(journalPath(root)));
});

test("a record that is not one collect writes is refused before anything is removed", (t) => {
  const hash = "0".repeat(64);
  const good = { before: hash, after: hash, entries: [{ name: "1-first.md", sha256: hash }] };
  assert.equal(journalProblem(good), "");
  for (const [record, expected] of [
    [{ ...good, extra: 1 }, /exactly before, after and entries/],
    [{ ...good, before: "x" }, /SHA-256/],
    [{ ...good, entries: [] }, /non-empty/],
    [{ ...good, entries: [{ name: "../CHANGELOG.md", sha256: hash }] }, /not an entry file name/],
    [{ ...good, entries: [{ name: "1-first.md", sha256: hash, path: "/etc" }] }, /exactly name and sha256/],
    [{ ...good, entries: [good.entries[0], good.entries[0]] }, /appears twice/],
    [[], /not an object/],
  ]) assert.match(journalProblem(record), expected);

  const root = tree(t, TWO);
  const changelogHash = createHash("sha256").update(CHANGELOG).digest("hex");
  writeFileSync(journalPath(root), JSON.stringify({ before: hash, after: changelogHash, entries: [{ name: "../CHANGELOG.md", sha256: changelogHash }] }));
  const errors = [];
  assert.equal(main(["collect", "--root", root], { out: quiet, err: (line) => errors.push(line) }), 2);
  assert.match(errors.join("\n"), /not a collect's record: entry name "\.\.\/CHANGELOG\.md"/);
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), CHANGELOG);
  for (const name of Object.keys(TWO)) assert.ok(existsSync(join(entriesDir(root), name)));
});

test("a recorded entry that is now a link is refused, not removed", (t) => {
  const root = tree(t, { "1-first.md": "- First.\n" });
  const target = join(root, "kept.md");
  writeFileSync(target, "- First.\n");
  rmSync(join(entriesDir(root), "1-first.md"));
  symlinkSync(target, join(entriesDir(root), "1-first.md"));
  const hash = createHash("sha256").update("- First.\n").digest("hex");
  const changelogHash = createHash("sha256").update(CHANGELOG).digest("hex");
  writeFileSync(journalPath(root), JSON.stringify({ before: "0".repeat(64), after: changelogHash, entries: [{ name: "1-first.md", sha256: hash }] }));
  const errors = [];
  assert.equal(main(["collect", "--root", root], { out: quiet, err: (line) => errors.push(line) }), 2);
  assert.match(errors.join("\n"), /not a regular file/);
  assert.ok(existsSync(join(entriesDir(root), "1-first.md")) && existsSync(target));
});

test("an entry whose text already appears under Unreleased, as in a code example, is still added", (t) => {
  const withExample = CHANGELOG.replace("- An entry already here,", "```text\n- Report the deployment when starting.\n```\n- An entry already here,");
  const root = tree(t, { "1-report.md": "- Report the deployment when starting.\n" });
  writeFileSync(join(root, "CHANGELOG.md"), withExample);
  assert.equal(main(["collect", "--root", root], { out: quiet, err: quiet }), 0);
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"),
    withExample.replace("## Unreleased\n\n", "## Unreleased\n\n- Report the deployment when starting.\n"));
  assert.equal(existsSync(entriesDir(root)), false);
});

test("collect with no entry changes nothing", (t) => {
  const root = tree(t, null);
  assert.equal(main(["collect", "--root", root], { out: quiet, err: quiet }), 0);
  assert.equal(readFileSync(join(root, "CHANGELOG.md"), "utf8"), CHANGELOG);
});

test("an empty Unreleased takes its entries before the next heading", () => {
  const text = collectInto("# Changelog\n\n## Unreleased\n\n## v1.0.0\n\n- Released.\n", [{ name: "1-a.md", text: "- A.\n" }]);
  assert.equal(text, "# Changelog\n\n## Unreleased\n\n- A.\n\n## v1.0.0\n\n- Released.\n");
});

test("the command checks the tree and runs as a script", () => {
  const run = spawnSync(process.execPath, [SCRIPT, "check"], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /changelog entr(y|ies) under changelog\//);
});

test("the command runs through a symbolic link to the checkout", (t) => {
  const outside = mkdtempSync(join(tmpdir(), "changelog-entries-link-"));
  t.after(() => rmSync(outside, { recursive: true, force: true }));
  const link = join(outside, "checkout");
  symlinkSync(ROOT, link, "dir");
  const run = spawnSync(process.execPath, [join(link, "scripts", "changelog-entries.mjs"), "--help"], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /^usage: /);
});

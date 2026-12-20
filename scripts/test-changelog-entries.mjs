// Changelog entries (scripts/changelog-entries.mjs): every entry under
// changelog/ is one list item, and `collect` moves two entries under
// CHANGELOG.md's Unreleased and removes their files, all or nothing.
// Node builtins only: node scripts/test-changelog-entries.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { checkEntry, collectInto, entriesDir, listEntryFiles, main } from "./changelog-entries.mjs";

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

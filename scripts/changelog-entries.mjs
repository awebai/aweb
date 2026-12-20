#!/usr/bin/env node
// Changelog entries: one file per change, moved into CHANGELOG.md's Unreleased
// section by this command.
//
// A pull request writes its entry as a file of its own under changelog/,
// and not into CHANGELOG.md, so two pull requests that share no code do not
// conflict over their entries. `collect` moves every entry under
// "## Unreleased" and removes the entry files. docs/contributing.md,
// "Changelog entries", owns the rule.
//
// This copies the framework's release-notes mechanism
// (framework/scripts/assemble-release-notes.mjs: the same name rule, file-name
// order, all or nothing, files removed once moved). That script cannot take
// the root changelog: it moves entries into "## <Section>" headings of a
// per-version file, where the root changelog is one Unreleased list of bare
// bullets whose other "## " headings are releases.
//
// The module exports what its test reads and runs as a command only when it
// is the entry script. Node builtins only.

import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, rmdirSync, writeFileSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const ENTRY_NAME = /^[a-z0-9][a-z0-9-]*\.md$/;
export const UNRELEASED = "## Unreleased";
const COMMAND = "node scripts/changelog-entries.mjs";

export const changelogPath = (root) => join(root, "CHANGELOG.md");
/** Where entries wait. The directory exists only while it holds one: anything in it is an uncollected entry. */
export const entriesDir = (root) => join(root, "changelog");
/** A collect's record, written before CHANGELOG.md and removed after the entry files: present only while a collect is unfinished. */
export const journalPath = (root) => join(root, ".changelog-collect.json");
/** Held by one collect from its first read to its last removal; never broken by collect itself. */
export const lockPath = (root) => join(root, ".changelog-collect.lock");

const USAGE = `usage: ${COMMAND} check|collect [--root <dir>]`;
const HELP = `${USAGE}

  check     print the problems of every entry under changelog/
  collect   move every entry under CHANGELOG.md's "${UNRELEASED}" and remove
            the entry files (and changelog/ once it is empty)
  --root    the tree to work in (default: the checkout this script is in)

An entry is one Markdown file directly under changelog/, named like
991-short-slug.md, holding one list item: a first line "- ..." and any
further lines indented by two spaces or blank. Files are taken in file-name
order, as plain strings (what \`LC_ALL=C ls\` prints), and go at the top
of Unreleased, before what it already holds (its last part may be a
"### Breaking changes" subsection). All or nothing: with one problem anywhere, every
problem is printed and nothing is written or removed.

collect first writes .changelog-collect.json, the changelog's SHA-256 before
and after and each entry's, then CHANGELOG.md, then removes the entry files
and the record. No entry file is removed before CHANGELOG.md holds it. A
collect that failed or was stopped leaves the record; the next collect reads
it, finishes the cleanup if CHANGELOG.md was written or starts again if it
was not, and refuses if CHANGELOG.md has changed since. It checks every
remaining entry file before removing any, and never overwrites a
CHANGELOG.md.tmp or .changelog-collect.json.tmp it did not leave. check
refuses while any of these files is there.

One collect runs at a time: it holds .changelog-collect.lock from start to
end and releases it when it ends, also on a failure. A collect that was
killed leaves the lock, and every collect refuses while it is there: once
no collect is running, remove it and run collect again, which finishes the
killed one.

exit status: 0 done, nothing to do or no problem; 2 refused or problems found.
`;

const blank = (line) => line.trim() === "";
const byCodeUnit = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function toLines(text) {
  const lines = text.split("\n");
  if (lines.at(-1) === "") lines.pop();
  return lines;
}
function trimBlank(lines) {
  let start = 0, end = lines.length;
  while (start < end && blank(lines[start])) start++;
  while (end > start && blank(lines[end - 1])) end--;
  return lines.slice(start, end);
}

/** The problems of an entry file, empty when it is one: one list item and nothing else. */
export function checkEntry(name, text) {
  const problems = [];
  if (!ENTRY_NAME.test(name)) problems.push(`the file name must match ${ENTRY_NAME} (the issue's number or the task and a short slug, such as 991-short-slug.md)`);
  const lines = trimBlank(toLines(text));
  if (!lines.length) return [...problems, "the file is empty: an entry is one list item, \"- ...\""];
  if (!/^- \S/.test(lines[0])) problems.push(`line 1: an entry starts with "- " and its text (got ${JSON.stringify(lines[0].slice(0, 40))})`);
  lines.slice(1).forEach((line, index) => {
    if (!blank(line) && !line.startsWith("  ")) problems.push(`line ${index + 2}: a further line of the item is indented by two spaces; a second item or a heading is a second entry file`);
  });
  return problems;
}

/** The problems that stop a collection into this changelog. */
export function checkChangelog(text) {
  const count = toLines(text).filter((line) => line.trimEnd() === UNRELEASED).length;
  if (count === 0) return [`no "${UNRELEASED}" heading to collect into`];
  if (count > 1) return [`"${UNRELEASED}" appears ${count} times`];
  return [];
}

/**
 * The changelog with every entry in it. `entries` are checked entries
 * ({ name, text }), taken in file-name order whatever order they come in.
 * Each entry's lines, without leading and trailing blank lines, go at the
 * top of Unreleased, right after its heading and one blank line, before what
 * it already holds: its last part may be a "### Breaking changes" subsection,
 * which an entry must not land in. Every other line is kept byte for byte.
 */
export function collectInto(changelog, entries) {
  const lines = toLines(changelog);
  const start = lines.findIndex((line) => line.trimEnd() === UNRELEASED);
  let body = start + 1;
  while (body < lines.length && blank(lines[body])) body++;
  const added = [...entries].sort((a, b) => byCodeUnit(a.name, b.name)).flatMap((entry) => trimBlank(toLines(entry.text)));
  const following = body < lines.length && !lines[body].startsWith("#") ? [] : [""];
  return `${[...lines.slice(0, start + 1), "", ...added, ...following, ...lines.slice(body)].join("\n")}\n`;
}

/** Everything directly under changelog/, in file-name order; `regular` is false for a directory or a link. */
export function listEntryFiles(root) {
  const dir = entriesDir(root);
  if (!lstatSync(dir, { throwIfNoEntry: false })) return [];
  if (!lstatSync(dir).isDirectory()) throw new Error(`${relative(root, dir)} is not a directory`);
  return readdirSync(dir, { withFileTypes: true })
    .map((entry) => ({ name: entry.name, path: join(dir, entry.name), regular: entry.isFile() }))
    .sort((a, b) => byCodeUnit(a.name, b.name));
}

/** Every entry file's problems, as printable lines, and the entries that have none. */
export function readEntries(root) {
  const shown = (path) => relative(root, path).split("\\").join("/");
  const problems = [];
  const entries = [];
  for (const file of listEntryFiles(root)) {
    if (!file.regular) { problems.push(`${shown(file.path)}: not a regular file (an entry is one Markdown file directly under changelog/)`); continue; }
    const bytes = readFileSync(file.path);
    const text = bytes.toString("utf8");
    const own = checkEntry(file.name, text);
    problems.push(...own.map((problem) => `${shown(file.path)}: ${problem}`));
    if (!own.length) entries.push({ name: file.name, path: file.path, bytes, text });
  }
  return { problems, entries };
}

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") opts.help = true;
    else if (arg === "check" || arg === "collect") {
      if (opts.command) throw new Error(`one command only (got ${opts.command} and ${arg})`);
      opts.command = arg;
    } else if (arg === "--root" || arg.startsWith("--root=")) {
      const value = arg.includes("=") ? arg.slice("--root=".length) : argv[++i];
      if (!value) throw new Error("--root needs a value");
      opts.root = value;
    } else throw new Error(`unexpected argument ${JSON.stringify(arg)}`);
  }
  return opts;
}

/** Run the command; returns its exit status. */
export function main(argv, { out = (line) => console.log(line), err = (line) => console.error(line) } = {}) {
  let opts;
  try { opts = parseArgs(argv); } catch (error) { err(`${error.message}\n${USAGE}`); return 2; }
  if (opts.help) { out(HELP); return 0; }
  if (!opts.command) { err(USAGE); return 2; }
  const root = resolve(opts.root ?? join(dirname(fileURLToPath(import.meta.url)), ".."));
  const path = changelogPath(root);
  if (!existsSync(path)) { err(`${path} does not exist: --root must be a checkout of the repository`); return 2; }

  const staging = [lockPath(root), journalPath(root), temporaryOf(journalPath(root)), temporaryOf(path)].filter((file) => lstatSync(file, { throwIfNoEntry: false }));
  if (opts.command === "check" && staging.length) {
    err(`problems: ${staging.length}\n- ${staging.map((file) => `${relative(root, file)}: a collect did not finish, or the file is in collect's way; run collect`).join("\n- ")}`);
    return 2;
  }
  if (opts.command === "check") {
    let read;
    try { read = readEntries(root); } catch (error) { err(`refused: ${error.message}`); return 2; }
    const problems = [...read.problems, ...checkChangelog(readFileSync(path, "utf8")).map((problem) => `CHANGELOG.md: ${problem}`)];
    if (problems.length) { err(`problems: ${problems.length}\n- ${problems.join("\n- ")}`); return 2; }
    out(`${read.entries.length} changelog entr${read.entries.length === 1 ? "y" : "ies"} under changelog/, each one list item`);
    return 0;
  }

  // One writer per checkout, from recovery to the last removal.
  try { writeFileSync(lockPath(root), `${process.pid}\n`, { flag: "wx" }); } catch (error) {
    if (error.code !== "EEXIST") { err(`refused: ${error.message}; nothing was written or removed`); return 2; }
    err("refused: .changelog-collect.lock is there: another collect is running, or one was killed. Once no collect is running, remove the lock and run collect again; nothing was written or removed");
    return 2;
  }
  try { return collectHeld(root, path, { out, err }); }
  finally { rmSync(lockPath(root), { force: true }); }
}

/** The collect itself, run while holding the lock. Returns an exit status. */
function collectHeld(root, path, { out, err }) {
  if (existsSync(journalPath(root))) {
    const status = finishInterrupted(root, path, { out, err });
    if (status !== 0) return status;
  }
  const status = clearStaging(root, path, { out, err });
  if (status !== 0) return status;

  let read;
  try { read = readEntries(root); } catch (error) { err(`refused: ${error.message}`); return 2; }
  const changelog = readFileSync(path, "utf8");
  const problems = [...read.problems, ...checkChangelog(changelog).map((problem) => `CHANGELOG.md: ${problem}`)];
  if (problems.length) {
    err(`refused: ${problems.length}; nothing was written or removed\n- ${problems.join("\n- ")}`);
    return 2;
  }
  if (!read.entries.length) { out("nothing to do: no entry file under changelog/"); return 0; }

  // The record first, then the changelog, then the entry files: whenever this
  // stops, every entry is still a file or already in CHANGELOG.md, and the
  // record says which.
  const next = collectInto(changelog, read.entries);
  const journal = {
    before: sha256(changelog),
    after: sha256(next),
    entries: read.entries.map((entry) => ({ name: entry.name, sha256: sha256(entry.bytes) })),
  };
  let recorded = false;
  try {
    writeStaged(journalPath(root), `${JSON.stringify(journal, null, 2)}\n`);
    recorded = true;
    writeStaged(path, next);
  } catch (error) {
    if (recorded) rmSync(journalPath(root), { force: true });
    err(`refused: ${error.message}; nothing was written or removed`);
    return 2;
  }
  const names = read.entries.map((entry) => entry.name).join(", ");
  try { removeCollected(root, journal); } catch (error) {
    err(`CHANGELOG.md: ${read.entries.length} entr${read.entries.length === 1 ? "y" : "ies"} moved under "${UNRELEASED}": ${names}; but the cleanup failed: ${error.message}\nFix that and run collect again: it finishes this collect and adds no entry a second time.`);
    return 2;
  }
  out(`CHANGELOG.md: ${read.entries.length} entr${read.entries.length === 1 ? "y" : "ies"} moved under "${UNRELEASED}": ${names}; entry files removed`);
  return 0;
}

const sha256 = (data) => createHash("sha256").update(data).digest("hex");

/**
 * A file's temporary copy, with a fixed name so a later collect can find one
 * an interrupted collect left. It is created only if it does not exist
 * (never overwriting a file collect did not create) and removed on failure
 * only when this run created it.
 */
const temporaryOf = (path) => `${path}.tmp`;

function writeStaged(path, text) {
  const temporary = temporaryOf(path);
  writeFileSync(temporary, text, { flag: "wx" });
  try { renameSync(temporary, path); } catch (error) { rmSync(temporary, { force: true }); throw error; }
}

const HASH = /^[0-9a-f]{64}$/;
const sameKeys = (value, keys) => value !== null && typeof value === "object" && !Array.isArray(value)
  && Object.keys(value).sort().join() === [...keys].sort().join();

/** The problem with a record read from the checkout, or "" when it is one this script writes: exact keys, hashes, entry names, each name once. */
export function journalProblem(journal) {
  if (!sameKeys(journal, ["before", "after", "entries"])) return "it is not an object with exactly before, after and entries";
  if (!HASH.test(journal.before) || !HASH.test(journal.after)) return "before and after must be SHA-256 hex digests";
  if (!Array.isArray(journal.entries) || !journal.entries.length) return "entries must be a non-empty list";
  const names = new Set();
  for (const entry of journal.entries) {
    if (!sameKeys(entry, ["name", "sha256"])) return "each entry must have exactly name and sha256";
    if (typeof entry.name !== "string" || !ENTRY_NAME.test(entry.name)) return `entry name ${JSON.stringify(entry.name)} is not an entry file name`;
    if (!HASH.test(entry.sha256)) return `entry ${entry.name}: sha256 must be a SHA-256 hex digest`;
    if (names.has(entry.name)) return `entry ${entry.name} appears twice`;
    names.add(entry.name);
  }
  return "";
}

/** Read and check a record; throws with the problem. */
function readJournal(file) {
  let journal;
  try { journal = JSON.parse(readFileSync(file, "utf8")); } catch (error) { throw new Error(`${basename(file)} cannot be read (${error.message})`); }
  const problem = journalProblem(journal);
  if (problem) throw new Error(`${basename(file)} is not a collect's record: ${problem}`);
  return journal;
}

/**
 * Remove a published collect's entry files, then its record, then changelog/
 * once empty. Every remaining recorded file is checked first, and with one
 * that is not a regular file or differs from the one collected, nothing is
 * removed.
 */
function removeCollected(root, journal) {
  const dir = entriesDir(root);
  const dirStat = lstatSync(dir, { throwIfNoEntry: false });
  if (dirStat && !dirStat.isDirectory()) throw new Error("changelog is not a directory; nothing was removed");
  const remaining = [];
  for (const entry of journal.entries) {
    const file = join(dir, entry.name);
    const stat = lstatSync(file, { throwIfNoEntry: false });
    if (!stat) continue;
    if (!stat.isFile()) throw new Error(`changelog/${entry.name} is not a regular file; nothing was removed`);
    if (sha256(readFileSync(file)) !== entry.sha256) throw new Error(`changelog/${entry.name} changed since it was collected, and it is in CHANGELOG.md as collected: remove or rename the file yourself; nothing was removed`);
    remaining.push(file);
  }
  for (const file of remaining) rmSync(file);
  rmSync(journalPath(root));
  if (existsSync(dir) && !readdirSync(dir).length) rmdirSync(dir);
}

/** Finish what an earlier collect left, from its record. Returns an exit status: 0 to go on collecting. */
function finishInterrupted(root, path, { out, err }) {
  let journal;
  try { journal = readJournal(journalPath(root)); } catch (error) { err(`refused: ${error.message}; nothing was written or removed`); return 2; }
  const current = sha256(readFileSync(path));
  if (current === journal.before) {
    // Stopped after the record and before the rename: a CHANGELOG.md.tmp is
    // this collect's only when it holds exactly the recorded result.
    const temporary = temporaryOf(path);
    if (lstatSync(temporary, { throwIfNoEntry: false })) {
      if (!lstatSync(temporary).isFile() || sha256(readFileSync(temporary)) !== journal.after) {
        err(`refused: ${basename(temporary)} is not the stopped collect's result: remove or rename it yourself; nothing was written or removed`);
        return 2;
      }
      rmSync(temporary);
    }
    rmSync(journalPath(root));
    out("an earlier collect stopped before writing CHANGELOG.md: starting again");
    return 0;
  }
  if (current !== journal.after) {
    err("refused: an earlier collect did not finish and CHANGELOG.md has changed since; compare it with .changelog-collect.json's entries, then remove that file; nothing was written or removed");
    return 2;
  }
  try { removeCollected(root, journal); } catch (error) { err(`refused: finishing an earlier collect: ${error.message}`); return 2; }
  out(`an earlier collect had written CHANGELOG.md: its entry files are removed (${journal.entries.map((entry) => entry.name).join(", ")})`);
  return 0;
}

/**
 * Before a new collect: a record's temporary copy is a collect stopped while
 * writing its record, which changed nothing, and is removed when it is such
 * a record for the changelog as it is; anything else in a staging path is
 * refused, never overwritten. Returns an exit status: 0 to go on.
 */
function clearStaging(root, path, { out, err }) {
  const journalTemporary = temporaryOf(journalPath(root));
  if (lstatSync(journalTemporary, { throwIfNoEntry: false })) {
    let journal;
    try {
      if (!lstatSync(journalTemporary).isFile()) throw new Error(`${basename(journalTemporary)} is not a regular file`);
      journal = readJournal(journalTemporary);
    } catch (error) { err(`refused: ${error.message}: remove or rename it yourself; nothing was written or removed`); return 2; }
    if (journal.before !== sha256(readFileSync(path))) {
      err(`refused: ${basename(journalTemporary)} is not a record of CHANGELOG.md as it is: remove or rename it yourself; nothing was written or removed`);
      return 2;
    }
    rmSync(journalTemporary);
    out("an earlier collect stopped while writing its record, before changing anything: its record is removed");
  }
  if (lstatSync(temporaryOf(path), { throwIfNoEntry: false })) {
    err(`refused: ${basename(temporaryOf(path))} is in collect's way and collect did not leave it: remove or rename it yourself; nothing was written or removed`);
    return 2;
  }
  return 0;
}

/** Whether this file is the entry script, comparing physical paths: a checkout reached through a symbolic link is still this file. */
function isEntryScript() {
  if (!process.argv[1]) return false;
  try { return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url)); } catch { return false; }
}

if (isEntryScript()) process.exit(main(process.argv.slice(2)));

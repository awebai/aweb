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

import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, rmdirSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const ENTRY_NAME = /^[a-z0-9][a-z0-9-]*\.md$/;
export const UNRELEASED = "## Unreleased";
const COMMAND = "node scripts/changelog-entries.mjs";

export const changelogPath = (root) => join(root, "CHANGELOG.md");
/** Where entries wait. The directory exists only while it holds one: anything in it is an uncollected entry. */
export const entriesDir = (root) => join(root, "changelog");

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
problem is printed and nothing is written or removed. An entry already under
Unreleased as a whole item is not added again and its file is removed, so a
collect that wrote CHANGELOG.md but could not remove every file is finished
by running it again.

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

/**
 * Whether the entry is already under Unreleased as a whole item: its lines,
 * without leading and trailing blank lines, starting an item there and
 * ending it. A collect that wrote the changelog and then failed to remove an
 * entry file leaves the entry in both places; running it again removes the
 * file and does not add the entry a second time.
 */
export function publishedIn(changelog, entry) {
  const lines = toLines(changelog);
  const start = lines.findIndex((line) => line.trimEnd() === UNRELEASED);
  if (start < 0) return false;
  let end = start + 1;
  while (end < lines.length && !lines[end].startsWith("## ")) end++;
  const item = trimBlank(toLines(entry.text));
  for (let i = start + 1; i + item.length <= end; i++) {
    if (!item.every((line, k) => lines[i + k] === line)) continue;
    let next = i + item.length;
    while (next < end && blank(lines[next])) next++;
    if (next === end || !lines[next].startsWith("  ")) return true;
  }
  return false;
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
    const text = readFileSync(file.path, "utf8");
    const own = checkEntry(file.name, text);
    problems.push(...own.map((problem) => `${shown(file.path)}: ${problem}`));
    if (!own.length) entries.push({ name: file.name, path: file.path, text });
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

  let read;
  try { read = readEntries(root); } catch (error) { err(`refused: ${error.message}`); return 2; }
  const changelog = readFileSync(path, "utf8");
  const problems = [...read.problems, ...checkChangelog(changelog).map((problem) => `CHANGELOG.md: ${problem}`)];
  if (problems.length) {
    err(`${opts.command === "collect" ? "refused" : "problems"}: ${problems.length}${opts.command === "collect" ? "; nothing was written or removed" : ""}\n- ${problems.join("\n- ")}`);
    return 2;
  }
  if (opts.command === "check") { out(`${read.entries.length} changelog entr${read.entries.length === 1 ? "y" : "ies"} under changelog/, each one list item`); return 0; }
  if (!read.entries.length) { out("nothing to do: no entry file under changelog/"); return 0; }

  const added = read.entries.filter((entry) => !publishedIn(changelog, entry));
  const already = read.entries.filter((entry) => !added.includes(entry));
  if (added.length) {
    const temporary = `${path}.${process.pid}.tmp`;
    try { writeFileSync(temporary, collectInto(changelog, added)); renameSync(temporary, path); }
    finally { rmSync(temporary, { force: true }); }
  }
  const names = (entries) => entries.map((entry) => entry.name).join(", ");
  const done = [
    added.length ? `${added.length} entr${added.length === 1 ? "y" : "ies"} moved under "${UNRELEASED}": ${names(added)}` : "",
    already.length ? `already under "${UNRELEASED}", not added again: ${names(already)}` : "",
  ].filter(Boolean).join("; ");
  try {
    for (const entry of read.entries) rmSync(entry.path);
    const dir = entriesDir(root);
    if (existsSync(dir) && !readdirSync(dir).length) rmdirSync(dir);
  } catch (error) {
    err(`CHANGELOG.md: ${done}; but an entry file could not be removed: ${error.message}\nFix that and run collect again: it removes the files and adds no entry a second time.`);
    return 2;
  }
  out(`CHANGELOG.md: ${done}; entry files removed`);
  return 0;
}

/** Whether this file is the entry script, comparing physical paths: a checkout reached through a symbolic link is still this file. */
function isEntryScript() {
  if (!process.argv[1]) return false;
  try { return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url)); } catch { return false; }
}

if (isEntryScript()) process.exit(main(process.argv.slice(2)));

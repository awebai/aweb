// A local stand-in for the official catalog's framework repository (package-catalog.json
// "oats.framework"), built from this checkout's own framework payload (HEAD:./oats-package, the exact
// candidate tree) at the entry's path, so the real resolver can read the framework with no network.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = fileURLToPath(new URL("../..", import.meta.url));
export const catalog = JSON.parse(readFileSync(join(ROOT, "package-catalog.json"), "utf8"));
/** The entry without its `pair`, whose commit is the aweb repository's: a stand-in is read by its tag. */
export const { pair, ...entry } = catalog.packages["oats.framework"];

// Taken when this module loads, before a test file isolates its own process environment (whose PATH
// may then hold neither git nor tar).
const ENV = {
  ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1",
  GIT_AUTHOR_NAME: "Catalog Fixture", GIT_AUTHOR_EMAIL: "fixture@catalog.test", GIT_COMMITTER_NAME: "Catalog Fixture",
  GIT_COMMITTER_EMAIL: "fixture@catalog.test", GIT_AUTHOR_DATE: "2026-12-03T00:00:00Z", GIT_COMMITTER_DATE: "2026-12-03T00:00:00Z",
};
// As the Northwind fixture runs Git: no auto-gc or auto-maintenance child racing the clone, and no
// operator excludes or attributes file dropping payload files.
const GIT_CONFIG = ["init.defaultBranch=main", "commit.gpgsign=false", "tag.gpgsign=false", "gc.auto=0", "maintenance.auto=false", "core.excludesFile=/dev/null", "core.attributesFile=/dev/null"].flatMap((c) => ["-c", c]);
const git = (cwd, args, input) => execFileSync("git", [...GIT_CONFIG, "-C", cwd, ...args], { env: ENV, input, encoding: input === undefined ? "utf8" : undefined, maxBuffer: 64 * 1024 * 1024 });
const out = (cwd, args) => String(git(cwd, args)).trim();

/** A bare repository holding the candidate payload at the entry's path, on main, and tagged with each of `tags`. */
export function frameworkStandIn(t, tags) {
  const base = mkdtempSync(join(tmpdir(), "oats-framework-entry-"));
  t.after(() => rmSync(base, { recursive: true, force: true }));
  const candidateTree = out(ROOT, ["rev-parse", "HEAD:./oats-package"]);
  const payload = join(base, "work", entry.path);
  mkdirSync(payload, { recursive: true });
  // Archived from the repository's top level: run from a subdirectory, `git archive <tree>` keeps
  // only the part of the tree under that subdirectory's path.
  execFileSync("tar", ["-x", "-C", payload], { env: ENV, input: git(out(ROOT, ["rev-parse", "--show-toplevel"]), ["archive", "--format=tar", candidateTree], null) });
  const work = join(base, "work");
  git(work, ["init", "-q"]); git(work, ["add", "-A"]); git(work, ["commit", "-qm", "the candidate framework payload"]);
  const commit = out(work, ["rev-parse", "HEAD"]);
  assert.equal(out(work, ["rev-parse", `HEAD:${entry.path}`]), candidateTree, "the stand-in carries the candidate tree exactly");
  for (const tag of tags) git(work, ["tag", tag, commit]);
  const bare = join(base, "framework.git");
  git(base, ["clone", "-q", "--bare", work, bare]);
  return { base, bare, commit, candidateTree, payload };
}

/** The shipped catalog with only its framework entry's url pointing at a stand-in tagged with the entry's
 *  exact ref, written to a file for OATS_PACKAGE_CATALOG. Every other entry, the ref and the path are the
 *  shipped ones. */
export function standInCatalog(t) {
  const { base, bare } = frameworkStandIn(t, [entry.ref]);
  const file = join(base, "package-catalog.json");
  writeFileSync(file, JSON.stringify({ ...catalog, packages: { ...catalog.packages, "oats.framework": { ...entry, url: bare } } }, null, 2) + "\n");
  return file;
}

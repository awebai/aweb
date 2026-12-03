// The official catalog's own framework entry (package-catalog.json "oats.framework"), resolved by the
// real immutable Git resolver against a local stand-in for its repository, built from this checkout's
// own framework payload (HEAD:./oats-package, the exact candidate tree).
//
// With the entry's exact tag absent, resolution refuses: it does not fall back to another tag
// convention, a branch, this checkout or the previous repository. With that tag present, it resolves
// the payload's manifest version at the entry's nested path, to the digest of the candidate tree.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { resolvePackages } from "../lib/packages.mjs";
import * as realRemote from "../lib/remote.mjs";
import { contentDigest, OATS_ALIAS_SYMLINK } from "../lib/remote.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const entry = JSON.parse(readFileSync(join(ROOT, "package-catalog.json"), "utf8")).packages["oats.framework"];
const version = entry.ref.split("/").at(-1);
const manifest = JSON.parse(readFileSync(join(ROOT, "oats-package", "oats-package.json"), "utf8"));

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
function standIn(t, tags) {
  const base = mkdtempSync(join(tmpdir(), "oats-framework-entry-"));
  t.after(() => rmSync(base, { recursive: true, force: true }));
  const candidateTree = out(ROOT, ["rev-parse", "HEAD:./oats-package"]);
  const payload = join(base, "work", entry.path);
  mkdirSync(payload, { recursive: true });
  // Archived from the repository's top level: run from a subdirectory, `git archive <tree>` keeps
  // only the part of the tree under that subdirectory's path.
  execFileSync("tar", ["-x", "-C", payload], { input: git(out(ROOT, ["rev-parse", "--show-toplevel"]), ["archive", "--format=tar", candidateTree], null) });
  const work = join(base, "work");
  git(work, ["init", "-q"]); git(work, ["add", "-A"]); git(work, ["commit", "-qm", "the candidate framework payload"]);
  const commit = out(work, ["rev-parse", "HEAD"]);
  assert.equal(out(work, ["rev-parse", `HEAD:${entry.path}`]), candidateTree, "the stand-in carries the candidate tree exactly");
  for (const tag of tags) git(work, ["tag", tag, commit]);
  const bare = join(base, "framework.git");
  git(base, ["clone", "-q", "--bare", work, bare]);
  return { base, bare, commit, candidateTree, payload };
}

/** The real lib/remote.mjs through resolvePackages' remote seam, recording each call's target:
 *  { call, ref, at } for an observation, { call, ref, commit, path } for a read at a commit (for
 *  memoAtCommit, the path its cache key names). */
function recordingRemote() {
  const calls = [];
  const remote = {};
  for (const [name, fn] of Object.entries(realRemote)) {
    if (typeof fn !== "function") { remote[name] = fn; continue; }
    remote[name] = (...args) => {
      if (name === "observeRemote") calls.push({ call: name, ref: String(args[0]), at: args[1]?.at });
      else if (typeof args[1] === "string" && /^[0-9a-f]{40}$/.test(args[1])) calls.push({ call: name, ref: String(args[0]), commit: args[1], path: typeof args[2] !== "string" ? null : name === "memoAtCommit" ? args[2].split("\0").pop() : args[2] });
      return fn(...args);
    };
  }
  return { remote, calls };
}

const resolve = (bare, base, remote) => resolvePackages(
  { schemaVersion: 2, name: "entry", packages: { "oats.framework": version } },
  { catalog: { "oats.framework": { ...entry, url: bare } }, remote, remoteOptions: { cacheDir: join(base, "cache") } },
);

test("the shipped catalog entry is the aweb repository's framework tag at the nested payload, at the payload's own version", () => {
  assert.equal(entry.url, "https://github.com/awebai/aweb.git");
  assert.equal(entry.ref, `framework/v${manifest.version}`);
  assert.equal(entry.path, "framework/oats-package");
  assert.equal(version, `v${manifest.version}`, "the catalog names the version the payload's manifest carries");
});

test("with the entry's exact tag absent, resolution refuses and falls back to no other tag, branch or checkout", { timeout: 120_000 }, async (t) => {
  // Present: the payload on main, and the same commit under the retired tag convention.
  const { bare, base } = standIn(t, [`oats-framework/${version}`]);
  const { remote, calls } = recordingRemote();
  await assert.rejects(resolve(bare, base, remote), (e) => {
    assert.ok(e.code, e.message);
    assert.ok(e.message.includes(entry.ref), `the refusal names the missing ref: ${e.message}`);
    return true;
  });
  // What the resolver actually asked the remote: the entry's repository at the entry's exact ref,
  // and nothing else (no other repository, tag or branch, and no read of any commit).
  assert.deepEqual(calls, [{ call: "observeRemote", ref: bare, at: entry.ref }]);
});

test("with the entry's exact tag present, resolution reads the manifest version at the nested path, to the candidate tree's digest", { timeout: 120_000 }, async (t) => {
  const { bare, base, commit, candidateTree, payload } = standIn(t, [entry.ref]);
  const { remote, calls } = recordingRemote();
  const { lock } = await resolve(bare, base, remote);
  assert.deepEqual(calls.filter((c) => c.call === "observeRemote"), [{ call: "observeRemote", ref: bare, at: entry.ref }]);
  assert.ok(calls.length > 1 && calls.every((c) => c.ref === bare), "every remote call targets the entry's repository");
  assert.ok(calls.filter((c) => c.commit).every((c) => c.commit === commit && (c.path === null || c.path === entry.path || c.path.startsWith(`${entry.path}/`))), JSON.stringify(calls));
  const fw = lock.packages["oats.framework"];
  assert.equal(fw.version, manifest.version);
  assert.equal(fw.commit, commit);
  assert.equal(fw.path, entry.path);
  assert.deepEqual(fw.capabilities, [...manifest.capabilities.map((c) => JSON.parse(readFileSync(join(ROOT, "oats-package", c, "oats.json"), "utf8")).capability)].sort());
  const digest = contentDigest(payload, { allowSymlinks: OATS_ALIAS_SYMLINK });
  assert.equal(fw.integrity, digest, "the lock's integrity is the digest of the checkout-derived candidate bytes");
  t.diagnostic(`candidate ${entry.path} tree ${candidateTree} version ${fw.version} integrity ${fw.integrity}`);
});

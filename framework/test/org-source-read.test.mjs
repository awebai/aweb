// The private org-source-read entry (aweb-adyx.31.7): the producer of reader contract v8 (sha256 29e5512c…) behind
// the internal callable agreed with the launcher's guard (docs/design/aweb-cli.md §2.8.2 at 88e7672c).
import test from "node:test";
import assert from "node:assert/strict";
import { Readable, Writable } from "node:stream";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { oatsError } from "../lib/errors.mjs";
import { OATS_ALIAS_SYMLINK, createReadSession, defaultCacheRoot, fetchRemoteTree, observeRemote, parseRepoRef, readRemoteFile, runGit, treeVerification } from "../lib/remote.mjs";
import { LOCK_FILE, LOCK_VERSION, verifyLockedPackage } from "../lib/packages.mjs";
import { discoverRepo, discoverWorkspace, loadLocal, observeWorkspace } from "../lib/workspace.mjs";
import { activateLocalInputs, localRevision, recordLocalInput, resetLocalInputs } from "../lib/local-inputs.mjs";
import { observeResolvedDeployment, resetResolvedDeployment } from "../lib/resolved-deployment.mjs";
import fs from "node:fs";
import childProcess from "node:child_process";
import { discoverOrStandalone } from "../lib/member-clone.mjs";
import { syncBuiltinESMExports } from "node:module";
import { entry, incompleteOf, REQUEST_LIMIT, unresolvedOf } from "../lib/org-source-read.mjs";

/** stdin as the guard hands it: a byte stream that ends. */
const stdinOf = (bytes) => Readable.from([Buffer.from(bytes)]);
/** stdout as the guard hands it: every write kept, and the number of writes. */
function stdoutDouble() {
  const chunks = [];
  let writes = 0;
  const stream = new Writable({ write(chunk, _enc, done) { writes++; chunks.push(Buffer.from(chunk)); done(); } });
  return { stream, text: () => Buffer.concat(chunks).toString("utf8"), writes: () => writes };
}
/** Run entry on `request` (an object, or raw text) with `env`; → { code, text, envelope }. */
async function run(request, env = {}) {
  const out = stdoutDouble();
  const code = await entry({ stdin: stdinOf(typeof request === "string" ? request : JSON.stringify(request)), stdout: out.stream, env });
  const text = out.text();
  assert.equal(out.writes(), 1, "entry writes its envelope once");
  assert.equal(text.endsWith("\n"), true);
  assert.equal(text.indexOf("\n"), text.length - 1, "one document and one newline");
  return { code, text, envelope: JSON.parse(text) };
}
const refusal = (code, details) => (r) => {
  assert.equal(r.code, 1);
  assert.deepEqual(Object.keys(r.envelope), ["schemaVersion", "ok", "error"]);
  assert.equal(r.envelope.schemaVersion, 1);
  assert.equal(r.envelope.ok, false);
  assert.equal(r.envelope.error.code, code);
  assert.equal(typeof r.envelope.error.message, "string");
  assert.deepEqual(r.envelope.error.details, details);
};
const EMPTY = { v: 8, repositories: [], packages: [] };
/** Every entry under root: path, mode, size, mtime and a regular file's content hash (atime excluded). */
function snapshotOf(root) {
  if (!existsSync(root)) return null;
  const out = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      const p = join(dir, name), s = lstatSync(p);
      out.push([p.slice(root.length), s.mode, s.size, s.mtimeMs, s.isFile() ? createHash("sha256").update(readFileSync(p)).digest("hex") : null]);
      if (s.isDirectory()) walk(p);
    }
  };
  walk(root);
  return out;
}

// ---------------------------------------------------------------------------
// v8 §4.1 and §4.2: a framework read error, as the row it becomes
// ---------------------------------------------------------------------------

const unreadable = (details) => oatsError("E_REMOTE_UNREADABLE", "untrusted text that decides nothing", details);
const DIAGNOSTICS_NULL = { status_code: null, signal: null, start: null };

test("git-failed keeps the one diagnostic the runtime gave, under the row's names, all three keys present", () => {
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: 128, signal: null, start: null })), { reason: "git-failed", status_code: 128, signal: null, start: null });
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: 129, signal: null, start: null })), { reason: "git-failed", status_code: 129, signal: null, start: null });
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: null, signal: "SIGKILL", start: null })), { reason: "git-failed", ...DIAGNOSTICS_NULL, signal: "SIGKILL" });
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: null, signal: null, start: "ENOENT" })), { reason: "git-failed", ...DIAGNOSTICS_NULL, start: "ENOENT" });
  // All null: nothing reported, the kernel's output budget included.
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: null, signal: null, start: null })), { reason: "git-failed", ...DIAGNOSTICS_NULL });
});

test("the producer normalises before encoding: an out-of-pattern or out-of-range diagnostic is null, never a malformed row", () => {
  for (const start of ["ERR_SPAWN-X", "enoent", "E", "E".padEnd(64, "A"), 7]) {
    assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: null, signal: null, start })), { reason: "git-failed", ...DIAGNOSTICS_NULL }, `start ${JSON.stringify(start)}`);
  }
  for (const signal of ["sigkill", "KILL", "SIG", "SIGABCDEFGHIJKLM", 9]) {
    assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: null, signal, start: null })), { reason: "git-failed", ...DIAGNOSTICS_NULL }, `signal ${JSON.stringify(signal)}`);
  }
  for (const status of [0, 1, 256, -1, 2.5, "128"]) {
    assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status, signal: null, start: null })), { reason: "git-failed", ...DIAGNOSTICS_NULL }, `status ${JSON.stringify(status)}`);
  }
  // Exactly the edges admitted.
  assert.equal(incompleteOf(unreadable({ reason: "git-failed", status: 2, signal: null, start: null })).status_code, 2);
  assert.equal(incompleteOf(unreadable({ reason: "git-failed", status: 255, signal: null, start: null })).status_code, 255);
  assert.equal(incompleteOf(unreadable({ reason: "git-failed", status: null, signal: "SIGABCDEFGHIJKL", start: null })).signal, "SIGABCDEFGHIJKL");
  assert.equal(incompleteOf(unreadable({ reason: "git-failed", status: null, signal: null, start: "E".padEnd(63, "A") })).start, "E".padEnd(63, "A"));
  // More than one still non-null: only the first of status_code, signal, start is kept.
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: 128, signal: "SIGTERM", start: "ENOENT" })), { reason: "git-failed", status_code: 128, signal: null, start: null });
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed", status: 1, signal: "SIGTERM", start: "ENOENT" })), { reason: "git-failed", status_code: null, signal: "SIGTERM", start: null });
  // Missing detail keys are nothing reported.
  assert.deepEqual(incompleteOf(unreadable({ reason: "git-failed" })), { reason: "git-failed", ...DIAGNOSTICS_NULL });
});

test("the total mapping: each framework reason by code and reason, never by text", () => {
  assert.deepEqual(incompleteOf(unreadable({ reason: "old-git", version: "2.39.5" })), { reason: "old-git", git_version: "2.39.5" });
  assert.deepEqual(incompleteOf(unreadable({ reason: "old-git", version: "2.40.0" })), { reason: "old-git", git_version: "2.40.0" });
  for (const version of [null, undefined, "", "v2.39", "2.39.5 (Apple Git-157)", "x".repeat(70), 2.39]) {
    assert.deepEqual(incompleteOf(unreadable({ reason: "old-git", version })), { reason: "old-git", git_version: null }, `version ${JSON.stringify(version)}`);
  }
  assert.deepEqual(incompleteOf(unreadable({ reason: "damaged" })), { reason: "damaged" });
  assert.deepEqual(incompleteOf(unreadable({ reason: "cache" })), { reason: "cache" });
  assert.deepEqual(incompleteOf(unreadable({ reason: "not-cached" })), { reason: "not-cached" });
  assert.deepEqual(incompleteOf(unreadable({ reason: "not-cached", corrupt: true })), { reason: "not-cached", corrupt: true });
  assert.deepEqual(incompleteOf(unreadable({ reason: "not-cached", corrupt: false })), { reason: "not-cached" });
  assert.deepEqual(incompleteOf(unreadable({ reason: "timeout" })), { reason: "timeout" });
  assert.deepEqual(incompleteOf(unreadable({ reason: "unknown", cancelled: true })), { reason: "unknown", cancelled: true });
  // The fallback is unreadable, never not-cached.
  for (const details of [{ reason: "killed", signal: "SIGKILL" }, { reason: "auth" }, { reason: "network" }, { reason: "not-found" },
    { reason: "unknown" }, { reason: "unknown", cancelled: false }, { reason: "unknown", abandoned: true }, { reason: "a-reason-of-a-later-framework" }, {}]) {
    assert.deepEqual(incompleteOf(unreadable(details)), { reason: "unreadable" }, JSON.stringify(details));
  }
  // The code decides first: a refusal with another code is unreadable, even with a reason that maps under E_REMOTE_UNREADABLE.
  for (const code of ["E_REPO_REF", "E_REMOTE_PATH_MISSING", "E_A_CODE_OF_A_LATER_FRAMEWORK"]) {
    assert.deepEqual(incompleteOf(oatsError(code, "untrusted text that decides nothing", { reason: "timeout" })), { reason: "unreadable" }, code);
  }
  // The same text under different reasons gives different rows: the message never decides.
  assert.notDeepEqual(incompleteOf(unreadable({ reason: "not-cached" })), incompleteOf(unreadable({ reason: "network" })));
});

test("a message is carried as untrusted text, cut to 300 UTF-8 bytes at a code-point boundary", () => {
  const short = oatsError("E_REMOTE_UNREADABLE", "git failed reading this host's cache", { reason: "timeout" });
  assert.deepEqual(incompleteOf(short, { message: true }), { reason: "timeout", message: "git failed reading this host's cache" });
  const long = oatsError("E_REMOTE_UNREADABLE", "é".repeat(200), { reason: "timeout" });
  const { message } = incompleteOf(long, { message: true });
  assert.equal(Buffer.byteLength(message), 300);
  assert.equal(message, "é".repeat(150));
  const odd = oatsError("E_REMOTE_UNREADABLE", `a${"€".repeat(120)}`, { reason: "timeout" });
  const cut = incompleteOf(odd, { message: true }).message;
  assert.equal(Buffer.byteLength(cut) <= 300, true);
  assert.equal(cut, `a${"€".repeat(99)}`);
  assert.equal(Buffer.from(cut, "utf8").toString("utf8"), cut, "no broken code point");
});

// ---------------------------------------------------------------------------
// The callable: one bounded request, one envelope, its exit status
// ---------------------------------------------------------------------------

// The in-process controls below hand entry its own `env`. That env supplies OATS_REMOTE_CACHE only: the default root
// (defaultCacheRoot) and git's HOME and PATH come from this process's environment. In the launch both are the one
// environment the launcher built; the spawned-child control below tests the process side.
test("an empty v8 request reads nothing and answers one ok envelope with exit 0, the cache root and its basis", async () => {
  const r = await run(EMPTY, {});
  assert.equal(r.code, 0);
  assert.deepEqual(r.envelope, { schemaVersion: 1, ok: true, result: { v: 8, cache: { root: defaultCacheRoot(), basis: "default" }, repositories: [], packages: [] } });
});

test("the cache root: OATS_REMOTE_CACHE when it is set, the default when it is unset or empty, and a relative value refused", async () => {
  assert.deepEqual((await run(EMPTY, { OATS_REMOTE_CACHE: "/srv/oats-cache" })).envelope.result.cache, { root: "/srv/oats-cache", basis: "OATS_REMOTE_CACHE" });
  assert.deepEqual((await run(EMPTY, { OATS_REMOTE_CACHE: "" })).envelope.result.cache, { root: defaultCacheRoot(), basis: "default" });
  refusal("E_CACHE_ROOT_INVALID", { v: 8, variable: "OATS_REMOTE_CACHE", fault: "relative" })(await run(EMPTY, { OATS_REMOTE_CACHE: "cache/here" }));
  // The entry reads its env argument, not its own process's.
  const saved = process.env.OATS_REMOTE_CACHE;
  process.env.OATS_REMOTE_CACHE = "relative/in/process";
  try { assert.equal((await run(EMPTY, {})).envelope.result.cache.basis, "default"); }
  finally { if (saved === undefined) delete process.env.OATS_REMOTE_CACHE; else process.env.OATS_REMOTE_CACHE = saved; }
});

test("in a child process, as the guard runs it: with OATS_REMOTE_CACHE unset the default root is under the process's own HOME", () => {
  const home = mkdtempSync(join(tmpdir(), "oats-org-source-home-"));
  try {
    const module = fileURLToPath(new URL("../lib/org-source-read.mjs", import.meta.url));
    const driver = `import { entry } from ${JSON.stringify(module)}; process.exitCode = await entry({ stdin: process.stdin, stdout: process.stdout, env: process.env });`;
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", driver], {
      input: JSON.stringify(EMPTY), cwd: "/", env: { PATH: process.env.PATH, HOME: home, NODE_DISABLE_COMPILE_CACHE: "1" }, encoding: "utf8",
    });
    assert.equal(child.status, 0, child.stderr);
    assert.equal(child.stderr, "");
    assert.deepEqual(JSON.parse(child.stdout).result.cache, { root: join(home, ".cache", "oats", "remotes"), basis: "default" });
  } finally { rmSync(home, { recursive: true, force: true }); }
});

test("the request's version: v 8 only; any other is E_REQUEST_INVALID with details.v", async () => {
  refusal("E_REQUEST_INVALID", { v: 3 })(await run({ ...EMPTY, v: 3 }));
  refusal("E_REQUEST_INVALID", { v: 9 })(await run({ ...EMPTY, v: 9 }));
  refusal("E_REQUEST_INVALID", { v: null })(await run({ ...EMPTY, v: "8" }));
  refusal("E_REQUEST_INVALID", { v: null })(await run({ repositories: [], packages: [] }));
});

test("the request is one closed JSON object: not JSON, a duplicate member, an unknown member or a wrong type is refused", async () => {
  for (const text of ["", "{", "[]", "8", '{"v":8,"repositories":[],"packages":[]} {}', '{"v":8,"v":8,"repositories":[],"packages":[]}', "﻿{\"v\":8,\"repositories\":[],\"packages\":[]}"]) {
    const r = await run(text);
    assert.equal(r.envelope.error?.code, "E_REQUEST_INVALID", JSON.stringify(text));
  }
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, extra: 1 }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ v: 8, packages: [] }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ v: 8, repositories: [] }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, repositories: {} }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, repositories: [{ source: "github.com/o/r", extra: 1 }] }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, packages: [{ id: "oats.okf" }] }));
});

test("the request's bounds: 64 KiB of stdin, 64 rows of each kind, no duplicate key or id, forge-form sources", async () => {
  // At the limit the request is read; one byte over is refused before it is parsed.
  const padded = (bytes) => { const base = JSON.stringify(EMPTY); return `${base.slice(0, -1)}${" ".repeat(bytes - base.length)}}`; };
  assert.equal(Buffer.byteLength(padded(REQUEST_LIMIT)), REQUEST_LIMIT);
  assert.equal((await run(padded(REQUEST_LIMIT))).code, 0);
  refusal("E_REQUEST_INVALID", { v: null })(await run(padded(REQUEST_LIMIT + 1)));
  const repos = (n) => Array.from({ length: n }, (_, i) => ({ source: `github.com/o/r${i}` }));
  const pkgs = (n) => Array.from({ length: n }, (_, i) => ({ id: `p${i}`, version: "v1.0.0" }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, repositories: repos(65) }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, packages: pkgs(65) }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, repositories: [{ source: "github.com/o/r" }, { source: "github.com/o/r" }] }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, packages: [{ id: "p", version: "v1" }, { id: "p", version: "v2" }] }));
  for (const source of ["https://github.com/o/r", "git:github.com/o/r", "/abs/path", "file:///x", "github.com/o", "github.com/o/r/x", "Github.com/o/r", "github.com/o/r.git", "", 7]) {
    refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, repositories: [{ source }] }));
  }
  for (const id of ["", "Oats", "../x", 7]) refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, packages: [{ id, version: "v1" }] }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, packages: [{ id: "p", version: "" }] }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, packages: [{ id: "p", version: "v".repeat(257) }] }));
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, packages: [{ id: "p".repeat(257), version: "v1" }] }));
});

test("the deployment: absolute when given, else E_DEPLOYMENT_INVALID; its lock path at most 1 024 bytes, else E_REQUEST_INVALID", async () => {
  refusal("E_DEPLOYMENT_INVALID", { v: 8 })(await run({ ...EMPTY, deployment: "relative/dir" }));
  refusal("E_DEPLOYMENT_INVALID", { v: 8 })(await run({ ...EMPTY, deployment: "" }));
  refusal("E_DEPLOYMENT_INVALID", { v: 8 })(await run({ ...EMPTY, deployment: 7 }));
  const lockOf = (dir) => `${dir}/oats-lock.json`;
  const deploymentWithLockOf = (bytes) => `/${"d".repeat(bytes - lockOf("/").length)}`;
  assert.equal(Buffer.byteLength(lockOf(deploymentWithLockOf(1024))), 1024);
  assert.equal((await run({ ...EMPTY, deployment: deploymentWithLockOf(1024) })).code, 0);
  refusal("E_REQUEST_INVALID", { v: 8 })(await run({ ...EMPTY, deployment: deploymentWithLockOf(1025) }));
});

// ---------------------------------------------------------------------------
// Package rows (v3 §7.1, v8 §2-§3, v9 §1.2, §2, §2.2), read from a real cache and a real lock
// ---------------------------------------------------------------------------

const GIT_ENV = { ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t" };
const git = (cwd, ...args) => execFileSync("git", args, { cwd, env: GIT_ENV, stdio: ["pipe", "pipe", "pipe"] }).toString("utf8").trim();
const scratchRoots = [];
const scratchDir = () => { const d = mkdtempSync(join(tmpdir(), "oats-org-source-")); scratchRoots.push(d); return d; };
test.after(() => { for (const d of scratchRoots) rmSync(d, { recursive: true, force: true }); });

/** A bare repository holding `files`, committed once. */
function bareRepo(base, name, files) {
  const bare = join(base, `${name}.git`), work = join(base, `${name}-work`);
  git(base, "init", "-q", "--bare", "-b", "main", bare);
  git(base, "init", "-q", "-b", "main", work);
  for (const [rel, body] of Object.entries(files)) { mkdirSync(join(work, rel, ".."), { recursive: true }); writeFileSync(join(work, rel), body); }
  git(work, "add", "-A"); git(work, "commit", "-q", "-m", "c"); git(work, "push", "-q", bare, "HEAD:main");
  return { bare, commit: git(work, "rev-parse", "HEAD") };
}
const SOUL_YAML = (name, extra = "") => `schemaVersion: 2\nname: ${name}\ndescription: d\nwork: directory\n${extra}`;

/** A package `p` (capability c, soul s) cached under `cacheDir` and verified there as a spawn verifies it, with a
 *  deployment whose lock pins it. → { deployment, lockFile, cacheDir, bare, entry }. `entry` overrides lock fields. */
async function verifiedPackage({ entry: override = {}, verify = true, soul = SOUL_YAML("s"), others = {} } = {}) {
  const base = scratchDir(), cacheDir = join(base, "cache"), deployment = join(base, "deployment");
  const { bare, commit } = bareRepo(base, "p", {
    "oats-package/oats-package.json": JSON.stringify({ package: "p", version: "1.0.0", capabilities: ["c"], souls: ["souls/s"] }),
    "oats-package/c/oats.json": JSON.stringify({ capability: "c", version: "1.0.0" }),
    "oats-package/souls/s/soul.yaml": soul,
    "oats-package/souls/s/AGENTS.md": "# s\n",
  });
  const session = createReadSession();
  try {
    await observeRemote(bare, { cacheDir, session });
    const dest = join(base, "tree");
    const { digest } = await fetchRemoteTree(bare, commit, "oats-package", dest, { cacheDir, session, allowSymlinks: OATS_ALIAS_SYMLINK });
    const entry = { source: "catalog:p", url: bare, version: "v1.0.0", commit, path: "oats-package", integrity: digest, capabilities: ["c"],
      souls: [{ name: "s", path: "souls/s", digest: `sha256-${"1".repeat(64)}` }], ...override };
    if (verify) await verifyLockedPackage("p", entry, bare, { cacheDir, session });
    mkdirSync(deployment);
    writeFileSync(join(deployment, LOCK_FILE), `${JSON.stringify({ lockfileVersion: LOCK_VERSION, packages: { p: entry, ...others } }, null, 2)}\n`);
    return { deployment, lockFile: join(deployment, LOCK_FILE), cacheDir, bare, entry };
  } finally { await session.close(); }
}
const pinOf = (f) => ({ source: f.entry.source, commit: f.entry.commit, path: f.entry.path, integrity: f.entry.integrity, lock: f.lockFile });
const packagesOf = async (f, packages, extra = {}) => {
  const r = await run({ v: 8, repositories: [], packages, ...(f ? { deployment: f.deployment } : {}), ...extra }, f ? { OATS_REMOTE_CACHE: f.cacheDir } : {});
  assert.equal(r.code, 0, r.text);
  return r.envelope.result.packages;
};

test("a verified package: its pin is the lock entry's own source (not its url), with its capabilities and souls at the pin", async () => {
  const f = await verifiedPackage();
  assert.notEqual(f.entry.source, f.entry.url);
  const before = snapshotOf(f.cacheDir);
  const [row] = await packagesOf(f, [{ id: "p", version: "v1.0.0" }]);
  assert.deepEqual(snapshotOf(f.cacheDir), before, "the read writes nothing under the cache root");
  assert.deepEqual(row, {
    id: "p", version: "v1.0.0", status: "verified", pin: pinOf(f),
    capabilities: [{ name: "c", dir: "oats-package/c", private: false }],
    souls: [{ name: "s", path: "souls/s", dir: "oats-package/souls/s", resolutions: [] }],
    problems: [], souls_skipped: false,
  });
});

test("not verified, each why: no deployment, no lock, no entry, another version, no recorded verification", async () => {
  assert.deepEqual(await packagesOf(null, [{ id: "p", version: "v1.0.0" }]), [{ id: "p", version: "v1.0.0", status: "not-verified", why: "no-deployment" }]);
  const empty = scratchDir();
  assert.deepEqual(await packagesOf({ deployment: empty, cacheDir: join(empty, "cache") }, [{ id: "p", version: "v1.0.0" }]),
    [{ id: "p", version: "v1.0.0", status: "not-verified", why: "no-lock", lock: join(empty, LOCK_FILE) }]);
  const f = await verifiedPackage();
  assert.deepEqual(await packagesOf(f, [{ id: "q", version: "v1.0.0" }]), [{ id: "q", version: "v1.0.0", status: "not-verified", why: "no-entry", lock: f.lockFile }]);
  assert.deepEqual(await packagesOf(f, [{ id: "p", version: "v2.0.0" }]), [{ id: "p", version: "v2.0.0", status: "not-verified", why: "version-differs", lock: f.lockFile }]);
  const unverified = await verifiedPackage({ verify: false });
  assert.deepEqual(await packagesOf(unverified, [{ id: "p", version: "v1.0.0" }]), [{ id: "p", version: "v1.0.0", status: "not-verified", why: "not-recorded", lock: unverified.lockFile }]);
});

test("an invalid lock makes every package row lock-invalid, before any field bound", async () => {
  const f = await verifiedPackage({ entry: { integrity: "sha256-short", source: `git:${"k".repeat(1100)}@main` }, verify: false });
  assert.deepEqual(await packagesOf(f, [{ id: "p", version: "v1.0.0" }, { id: "q", version: "v1" }]), [
    { id: "p", version: "v1.0.0", status: "not-verified", why: "lock-invalid", lock: f.lockFile },
    { id: "q", version: "v1", status: "not-verified", why: "lock-invalid", lock: f.lockFile },
  ]);
});

test("field-bytes: a lock entry's source or path over 1 024 bytes is the pinless incomplete row, source first; at 1 024 the ordinary pin", async () => {
  const sourceOf = (bytes) => `catalog:p${"x".repeat(bytes - "catalog:p".length)}`;
  const pathOf = (bytes) => `oats-package${"/x".repeat((bytes - "oats-package".length) / 2)}`;
  assert.equal(Buffer.byteLength(pathOf(1024)), 1024);
  const fieldBytes = (f, field) => ({ id: "p", version: "v1.0.0", status: "incomplete", reason: "over-budget", lock: f.lockFile, limit: { name: "field-bytes", field, value: 1024 } });
  const longSource = await verifiedPackage({ entry: { source: sourceOf(1025) }, verify: false });
  assert.deepEqual(await packagesOf(longSource, [{ id: "p", version: "v1.0.0" }]), [fieldBytes(longSource, "pin.source")]);
  const longPath = await verifiedPackage({ entry: { path: pathOf(1026) }, verify: false });
  assert.deepEqual(await packagesOf(longPath, [{ id: "p", version: "v1.0.0" }]), [fieldBytes(longPath, "pin.path")]);
  const both = await verifiedPackage({ entry: { source: sourceOf(1025), path: pathOf(1026) }, verify: false });
  assert.deepEqual(await packagesOf(both, [{ id: "p", version: "v1.0.0" }]), [fieldBytes(both, "pin.source")]);
  // At exactly 1 024 bytes the row is the ordinary one, here not verified (no record for that source and path).
  const gitSourceOf = (bytes) => `git:github.com/o/${"r".repeat(bytes - "git:github.com/o/@main".length)}@main`;
  assert.equal(Buffer.byteLength(gitSourceOf(1024)), 1024);
  const atBound = await verifiedPackage({ entry: { source: gitSourceOf(1024), path: pathOf(1024) }, verify: false });
  const [ordinary] = await packagesOf(atBound, [{ id: "p", version: "v1.0.0" }]);
  assert.equal(ordinary.why, "not-recorded", JSON.stringify(ordinary).slice(0, 400));
});

test("a URL-less catalogue entry: its pin source is its own source; with no catalogue entry for the id it is the existing refusal, as an unreadable row", async () => {
  const f = await verifiedPackage({ entry: { url: undefined }, verify: false });
  const [row] = await packagesOf(f, [{ id: "p", version: "v1.0.0" }]);
  assert.equal(row.status, "incomplete");
  assert.equal(row.reason, "unreadable");
  assert.deepEqual(row.pin, pinOf(f));
  assert.match(row.message, /neither the lock \(url\) nor a catalog entry/);
});

test("a package soul's resolutions, in its declared order: off, its own package, an unverified provider (the gate), an undeclared one, a missing one, an unread member", async () => {
  // q is locked and provides d, but has no recorded verification; r is locked, provides e, and is not requested.
  const other = (id, capability) => ({ source: `catalog:${id}`, url: "/nonexistent", version: "v1", commit: "a".repeat(40), path: "oats-package", integrity: `sha256-${"b".repeat(64)}`, capabilities: [capability] });
  const soul = SOUL_YAML("s", "capabilities:\n  z: off\n  c: { from: here }\n  d: { from: package }\n  e: { from: package }\n  m: { from: package }\n  w: { from: github.com/o/w }\n");
  const f = await verifiedPackage({ soul, others: { q: other("q", "d"), r: other("r", "e") } });
  const before = snapshotOf(f.cacheDir);
  const rows = await packagesOf(f, [{ id: "p", version: "v1.0.0" }, { id: "q", version: "v1" }]);
  assert.deepEqual(snapshotOf(f.cacheDir), before, "resolving writes nothing under the cache root");
  assert.deepEqual(rows[1], { id: "q", version: "v1", status: "not-verified", why: "not-recorded", lock: f.lockFile });
  const [own] = rows[0].souls;
  const shape = (r) => r.unresolved ? { ...r, unresolved: { ...r.unresolved, message: typeof r.unresolved.message } } : r;
  assert.deepEqual(own.resolutions.map(shape), [
    { name: "z", choice: "off" },
    { name: "c", choice: { from: "here" }, resolved: { kind: "package", package: "p", version: "v1.0.0", commit: f.entry.commit, repoKey: parseRepoRef(f.bare).key } },
    { name: "d", choice: { from: "package" }, unresolved: { code: "E_PACKAGE_MISSING", reason: "not-verified", message: "string" } },
    { name: "e", choice: { from: "package" }, unresolved: { code: "E_PACKAGE_MISSING", reason: "undeclared", message: "string" } },
    { name: "m", choice: { from: "package" }, unresolved: { code: "E_PACKAGE_MISSING", reason: null, message: "string" } },
    { name: "w", choice: { from: "github.com/o/w" }, unresolved: { code: "E_NOT_A_MEMBER", reason: "not-listed", repoKey: "github.com/o/w", message: "string" } },
  ]);
});

test("a lock entry whose path is not a wire path is that row's path-invalid, with no pin, before field-bytes; the valid row beside it keeps its result", async () => {
  const other = (id, path) => ({ source: `catalog:${id}`, url: "/nonexistent", version: "v1", commit: "a".repeat(40), path, integrity: `sha256-${"b".repeat(64)}`, capabilities: ["x"] });
  const dotted = `oats-package/../${"x".repeat(1100)}`;
  const f = await verifiedPackage({ others: { q: other("q", "/abs/oats-package"), r: other("r", dotted), e: other("e", "a//b"), d: other("d", "./a") } });
  const rows = await packagesOf(f, ["p", "q", "r", "e", "d"].map((id) => ({ id, version: id === "p" ? "v1.0.0" : "v1" })));
  assert.equal(rows[0].status, "verified");
  assert.deepEqual(rows[0].pin, pinOf(f));
  for (const [i, id] of [[1, "q"], [2, "r"], [3, "e"], [4, "d"]]) {
    assert.deepEqual(rows[i], { id, version: "v1", status: "not-verified", why: "path-invalid", lock: f.lockFile });
  }
  assert.doesNotMatch(JSON.stringify(rows), /\/abs\/oats-package|\.\.\//, "the raw path never reaches the envelope");
});

test("items: a package row over 4 096 items (souls, capabilities, resolutions, problems) is over-budget with its pin; at 4 096 the ordinary row", async () => {
  const soulWith = (n) => SOUL_YAML("s", `capabilities:\n${Array.from({ length: n }, (_, i) => `  k${i}: off\n`).join("")}`);
  const at = await verifiedPackage({ soul: soulWith(4094) });
  const [ordinary] = await packagesOf(at, [{ id: "p", version: "v1.0.0" }]);
  assert.equal(ordinary.status, "verified");
  assert.equal(ordinary.souls[0].resolutions.length, 4094);
  const over = await verifiedPackage({ soul: soulWith(4095) });
  assert.deepEqual(await packagesOf(over, [{ id: "p", version: "v1.0.0" }]), [
    { id: "p", version: "v1.0.0", status: "incomplete", reason: "over-budget", pin: pinOf(over), limit: { name: "items", value: 4096 } },
  ]);
});

/** A package whose pin path is `path` bytes long, built with git plumbing (a checkout of a path near 1 024 bytes
 *  fails on macOS, PATH_MAX 1 024), cached, and with its verification recorded through the kernel's own
 *  treeVerification record, as a host whose filesystem allows the copy records it. */
async function deepPackage(path) {
  const base = scratchDir(), cacheDir = join(base, "cache"), deployment = join(base, "deployment"), bare = join(base, "p.git");
  git(base, "init", "-q", "--bare", "-b", "main", bare);
  const blob = (text) => execFileSync("git", ["--git-dir", bare, "hash-object", "-w", "--stdin"], { input: text }).toString().trim();
  const tree = (entries) => execFileSync("git", ["--git-dir", bare, "mktree"], { input: entries.map((e) => `${e}\n`).join("") }).toString().trim();
  let node = tree([
    `100644 blob ${blob(JSON.stringify({ package: "p", version: "1.0.0", capabilities: ["c"] }))}\toats-package.json`,
    `040000 tree ${tree([`100644 blob ${blob(JSON.stringify({ capability: "c", version: "1.0.0" }))}\toats.json`])}\tc`,
  ]);
  for (const segment of path.split("/").reverse()) node = tree([`040000 tree ${node}\t${segment}`]);
  const commit = execFileSync("git", ["--git-dir", bare, "commit-tree", node, "-m", "c"], { env: GIT_ENV }).toString().trim();
  git(base, "--git-dir", bare, "update-ref", "refs/heads/main", commit);
  const integrity = `sha256-${"c".repeat(64)}`;
  const session = createReadSession();
  try {
    await observeRemote(bare, { cacheDir, session });
    assert.equal(treeVerification(bare, commit, path, integrity, { cacheDir, session }).record(), true);
  } finally { await session.close(); }
  const entry = { source: "catalog:p", url: bare, version: "v1.0.0", commit, path, integrity, capabilities: ["c"] };
  mkdirSync(deployment);
  writeFileSync(join(deployment, LOCK_FILE), `${JSON.stringify({ lockfileVersion: LOCK_VERSION, packages: { p: entry } }, null, 2)}\n`);
  return { deployment, lockFile: join(deployment, LOCK_FILE), cacheDir, bare, entry };
}

test("path-bytes: a returned path over 1 024 bytes (a capability dir under a long pin path) is over-budget with its pin; at 1 024 the ordinary row", async () => {
  const pinPath = (bytes) => `${"d/".repeat((bytes - 4) / 2)}pkgx`;
  const at = await deepPackage(pinPath(1022));
  const [ordinary] = await packagesOf(at, [{ id: "p", version: "v1.0.0" }]);
  assert.equal(ordinary.status, "verified", JSON.stringify(ordinary).slice(0, 300));
  assert.equal(Buffer.byteLength(ordinary.capabilities[0].dir), 1024);
  const over = await deepPackage(`${pinPath(1022)}y`);
  assert.deepEqual(await packagesOf(over, [{ id: "p", version: "v1.0.0" }]), [
    { id: "p", version: "v1.0.0", status: "incomplete", reason: "over-budget", pin: pinOf(over), limit: { name: "path-bytes", value: 1024 } },
  ]);
});

// ---------------------------------------------------------------------------
// Interruption: SIGTERM and broken streams close the session, remove the handlers and write nothing (the seam,
// 88e7672c): the entry rejects, and the guard turns a rejection into exit 70.
// ---------------------------------------------------------------------------

const listeners = (stdin, stdout) => ({ term: process.listenerCount("SIGTERM"), stdin: stdin.listenerCount("error"), stdout: stdout.listenerCount("error") });
/** stdin's error-listener count after an identical stream is read to its end (or its error) by a bare `for await`:
 *  Node's own iterator leaves its `finished` handler on a destroyed stream, so this is the count without the entry. */
async function bareReadCount(makeStdin) {
  const twin = makeStdin();
  try { for await (const chunk of twin) void chunk; } catch { /* the broken twin */ }
  return twin.listenerCount("error");
}

test("an answered request leaves no SIGTERM or stream-error handler behind", async () => {
  const makeStdin = () => stdinOf(JSON.stringify(EMPTY));
  const stdin = makeStdin(), out = stdoutDouble();
  const before = listeners(stdin, out.stream);
  assert.equal(await entry({ stdin, stdout: out.stream, env: {} }), 0);
  assert.deepEqual(listeners(stdin, out.stream), { ...before, stdin: await bareReadCount(makeStdin) });
});

test("a broken stdout: the entry rejects, writes nothing more and removes its handlers", async () => {
  const makeStdin = () => stdinOf(JSON.stringify(EMPTY));
  const stdin = makeStdin();
  let attempts = 0;
  const stdout = new Writable({ write(_chunk, _encoding, callback) { attempts += 1; callback(Object.assign(new Error("write EPIPE"), { code: "EPIPE" })); } });
  stdout.on("error", () => {}); // the test's own handler, so the count below is the entry's
  const before = listeners(stdin, stdout);
  await assert.rejects(entry({ stdin, stdout, env: {} }));
  assert.equal(attempts, 1, "one write, never retried");
  assert.deepEqual(listeners(stdin, stdout), { ...before, stdin: await bareReadCount(makeStdin) });
});

test("a broken stdin: the entry rejects, writes nothing and removes its handlers", async () => {
  const makeStdin = () => {
    const stream = new Readable({ read() { this.destroy(Object.assign(new Error("read ECONNRESET"), { code: "ECONNRESET" })); } });
    stream.on("error", () => {}); // the test's own handler
    return stream;
  };
  const stdin = makeStdin();
  const out = stdoutDouble();
  const before = listeners(stdin, out.stream);
  await assert.rejects(entry({ stdin, stdout: out.stream, env: {} }));
  assert.equal(out.writes(), 0);
  assert.deepEqual(listeners(stdin, out.stream), { ...before, stdin: await bareReadCount(makeStdin) });
});

test("SIGTERM to the process while it waits for its request: nothing on stdout, and the entry rejects (exit 70 at the guard)", async () => {
  const module = fileURLToPath(new URL("../lib/org-source-read.mjs", import.meta.url));
  // A stand-in for the guard's handling of the promise only: 0/1 from a resolution, 70 from a rejection.
  const driver = `import { entry } from ${JSON.stringify(module)};
process.stderr.write("ready\\n");
entry({ stdin: process.stdin, stdout: process.stdout, env: process.env }).then(
  (code) => { process.exitCode = code; },
  () => { process.stderr.write("rejected\\n"); process.exitCode = 70; process.stdin.destroy(); });`;
  const child = spawn(process.execPath, ["--input-type=module", "-e", driver], { cwd: "/", env: { PATH: process.env.PATH, HOME: scratchDir() }, stdio: ["pipe", "pipe", "pipe"] });
  let stdout = "", stderr = "";
  child.stdout.on("data", (d) => { stdout += d; });
  child.stderr.on("data", (d) => { stderr += d; if (stderr.includes("ready\n")) setTimeout(() => child.kill("SIGTERM"), 200); });
  const [code, signal] = await once(child, "exit");
  assert.equal(signal, null, "the entry handled the signal");
  assert.equal(code, 70);
  assert.equal(stdout, "");
  assert.match(stderr, /rejected/);
});

test("the entry's module closure: static imports only, of kernel modules, node: builtins or declared dependencies, and no process.exit call", () => {
  const seen = new Set(), todo = [fileURLToPath(new URL("../lib/org-source-read.mjs", import.meta.url))];
  const external = new Set();
  while (todo.length) {
    const file = todo.pop();
    if (seen.has(file)) continue;
    seen.add(file);
    const source = readFileSync(file, "utf8");
    assert.doesNotMatch(source, /\bimport\s*\(/, `${file}: a dynamic import`);
    assert.doesNotMatch(source, /\bprocess\.exit\s*\(/, `${file}: calls process.exit`);
    for (const [, specifier] of source.matchAll(/^\s*(?:import|export)\b[^;]*?\bfrom\s+"([^"]+)"|^\s*import\s+"([^"]+)"/gms)) {
      if (specifier === undefined) continue;
      if (specifier.startsWith(".")) todo.push(join(dirname(file), specifier));
      else external.add(specifier);
    }
  }
  assert.ok(seen.size > 1);
  const declared = Object.keys(JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).dependencies ?? {});
  assert.deepEqual([...external].filter((s) => !s.startsWith("node:") && !declared.includes(s)), [], "every bare import is a node: builtin or a declared dependency");
});

test("unresolved (v17 §1 item 5): mapped code/reason pairs, anything else null; repoKey only with E_NOT_A_MEMBER and a reason; a bad repoKey makes the reason null", () => {
  const err = (code, details, message = "m") => Object.assign(new Error(message), { code, details });
  const shape = (u) => ({ ...u, message: typeof u.message });
  // repoKey is the caller's: the matched requested key for not-read, the looked-up key for not-listed.
  assert.deepEqual(shape(unresolvedOf(err("E_NOT_A_MEMBER", { reason: "not-listed", repoKey: "github.com/o/w" }), { repoKey: "github.com/o/w" })), { code: "E_NOT_A_MEMBER", reason: "not-listed", repoKey: "github.com/o/w", message: "string" });
  assert.deepEqual(shape(unresolvedOf(err("E_NOT_A_MEMBER", { reason: "not-read", repoKey: "github.com/O/R" }), { repoKey: "github.com/o/r" })), { code: "E_NOT_A_MEMBER", reason: "not-read", repoKey: "github.com/o/r", message: "string" });
  // No valid repoKey to send (missing, not a string, empty, over 1 024 bytes): the choice is E_NOT_A_MEMBER, reason null, no repoKey.
  for (const repoKey of [undefined, null, 7, "", `g/${"k".repeat(1023)}`]) {
    assert.deepEqual(shape(unresolvedOf(err("E_NOT_A_MEMBER", { reason: "not-read" }), { repoKey })), { code: "E_NOT_A_MEMBER", reason: null, message: "string" }, String(repoKey).slice(0, 20));
  }
  assert.deepEqual(shape(unresolvedOf(err("E_NOT_A_MEMBER", { reason: "not-read" }), { repoKey: `g/${"k".repeat(1022)}` })).repoKey.length, 1024);
  // A member reason outside the map: null, and so no repoKey.
  assert.deepEqual(shape(unresolvedOf(err("E_NOT_A_MEMBER", { reason: "cannot-read" }), { repoKey: "github.com/o/r" })), { code: "E_NOT_A_MEMBER", reason: null, message: "string" });
  for (const reason of ["not-verified", "undeclared", "no-lock", "no-catalog"]) {
    assert.deepEqual(shape(unresolvedOf(err("E_PACKAGE_MISSING", { reason }), { repoKey: "x/y/z" })), { code: "E_PACKAGE_MISSING", reason, message: "string" }, reason);
  }
  // Ambiguity is typed from details.ambiguous; the list never reaches the wire.
  assert.deepEqual(shape(unresolvedOf(err("E_PACKAGE_MISSING", { capability: "c", ambiguous: ["a", "b"] }))), { code: "E_PACKAGE_MISSING", reason: "ambiguous", message: "string" });
  assert.equal(unresolvedOf(err("E_PACKAGE_MISSING", { capability: "c", ambiguous: ["a"] })).reason, null);
  assert.equal(unresolvedOf(err("E_PACKAGE_MISSING", { capability: "c" })).reason, null, "no provider");
  assert.equal(unresolvedOf(err("E_PACKAGE_MISSING", { reason: "some-future-reason" })).reason, null);
  assert.equal(unresolvedOf(err("E_PACKAGE_MISSING", { reason: "not-read" })).reason, null, "a cross-code reason");
  assert.equal(unresolvedOf(err("E_WORKSPACE_SCHEMA", { reason: "manifest-contract" })).reason, "manifest-contract");
  assert.equal(unresolvedOf(err("E_WORKSPACE_SCHEMA", { reason: "local-teams-closed" })).reason, null);
  // A remote reason is its §4.2 row reason, with none of the diagnostic keys; an unnamed one is unreadable.
  assert.deepEqual(shape(unresolvedOf(err("E_REMOTE_UNREADABLE", { reason: "git-failed", status: 128 }))), { code: "E_REMOTE_UNREADABLE", reason: "git-failed", message: "string" });
  // A resolution carries none of a row's diagnostic fields (v17 §1 item 5): no git_version, no corrupt.
  assert.deepEqual(shape(unresolvedOf(err("E_REMOTE_UNREADABLE", { reason: "old-git", version: "2.39.5" }))), { code: "E_REMOTE_UNREADABLE", reason: "old-git", message: "string" });
  assert.equal(unresolvedOf(err("E_REMOTE_UNREADABLE", { reason: "auth" })).reason, "unreadable");
  assert.deepEqual(shape(unresolvedOf(err("E_REMOTE_UNREADABLE", { reason: "not-cached", corrupt: true }))), { code: "E_REMOTE_UNREADABLE", reason: "not-cached", message: "string" });
  // Every other code, now or later: reason null, no repoKey even when one is offered.
  assert.deepEqual(shape(unresolvedOf(err("E_CAPABILITY_PRIVATE", { owner: "a/b/c" }), { repoKey: "a/b/c" })), { code: "E_CAPABILITY_PRIVATE", reason: null, message: "string" });
  assert.deepEqual(shape(unresolvedOf(err("E_SOME_FUTURE_CODE", { reason: "x", repoKey: "a/b/c" }))), { code: "E_SOME_FUTURE_CODE", reason: null, message: "string" });
  assert.ok(Buffer.byteLength(unresolvedOf(err("E_CAPABILITY_MISSING", {}, "é".repeat(400))).message) <= 300);
});

// ---------------------------------------------------------------------------
// Repository rows (v3 §3, v4 §2, v14 §2.1): read offline from the cache startup's own discovery filled
// ---------------------------------------------------------------------------

/** A temporary global git config whose `insteadOf` sends each of `urls` to the local `bare` (real git, ordinary
 *  sessions only: a read-only session runs git with no global config). → restore(). */
function insteadOf(base, bare, urls) {
  const cfg = join(base, `gitconfig-${createHash("sha256").update(bare).digest("hex").slice(0, 8)}`);
  writeFileSync(cfg, urls.map((u) => `[url "${bare}"]\n\tinsteadOf = ${u}\n`).join(""));
  const saved = process.env.GIT_CONFIG_GLOBAL;
  process.env.GIT_CONFIG_GLOBAL = cfg;
  return () => { if (saved === undefined) delete process.env.GIT_CONFIG_GLOBAL; else process.env.GIT_CONFIG_GLOBAL = saved; };
}

/** A member repository at the forge URL `url`, discovered online by startup's own discoverRepo into `cacheDir`.
 *  → { key, commit, observedAt, discovered }. */
async function discoveredMember(base, cacheDir, name, url, files) {
  const { bare } = bareRepo(base, name, files);
  const restore = insteadOf(base, bare, [url]);
  const session = createReadSession();
  try {
    const obs = await observeRemote(url, { cacheDir, session });
    const discovered = await discoverRepo(url, { remoteOptions: { cacheDir, session } });
    assert.equal(discovered.commit, obs.commit);
    return { key: obs.key, commit: obs.commit, observedAt: obs.observedAt, discovered };
  } finally { restore(); await session.close(); }
}
const MEMBER_FILES = {
  "souls/a/soul.yaml": SOUL_YAML("a", "capabilities:\n  x: { from: here }\n  y: { from: example.invalid/o/gone }\n"),
  "souls/a/AGENTS.md": "# a\n",
  "capabilities/x/oats.json": JSON.stringify({ capability: "x", version: "1.0.0" }),
  "capabilities/hidden/oats.json": JSON.stringify({ capability: "hidden", version: "1.0.0", private: true }),
};

test("no deployment: a requested source is read under git:<source>, exactly discoverRepo's catalogue at the recorded head, with its resolutions; the read writes nothing", async () => {
  const base = scratchDir(), cacheDir = join(base, "cache");
  const m = await discoveredMember(base, cacheDir, "r", "https://example.invalid/o/r.git", MEMBER_FILES);
  assert.equal(m.key, "example.invalid/o/r");
  const before = snapshotOf(cacheDir);
  const r = await run({ v: 8, repositories: [{ source: "example.invalid/o/r" }], packages: [] }, { OATS_REMOTE_CACHE: cacheDir });
  assert.deepEqual(snapshotOf(cacheDir), before, "the read writes nothing under the cache root");
  assert.equal(r.code, 0, r.text);
  const [row] = r.envelope.result.repositories;
  const shape = (x) => x.unresolved ? { ...x, unresolved: { ...x.unresolved, message: typeof x.unresolved.message } } : x;
  assert.deepEqual({ ...row, souls: row.souls.map((s) => ({ ...s, resolutions: s.resolutions.map(shape) })) }, {
    source: "example.invalid/o/r", status: "read", key: m.key, commit: m.commit, observed_at: m.observedAt,
    souls: m.discovered.souls.map((s) => ({ name: s.name, path: s.path, private: s.private, resolutions: [
      { name: "x", choice: { from: "here" }, resolved: { kind: "member", repoKey: m.key, commit: m.commit } },
      { name: "y", choice: { from: "example.invalid/o/gone" }, unresolved: { code: "E_NOT_A_MEMBER", reason: "not-listed", repoKey: "example.invalid/o/gone", message: "string" } },
    ] })),
    capabilities: m.discovered.capabilities.map((c) => ({ name: c.name, path: c.path, private: c.private })),
    problems: [], souls_skipped: [],
  });
  assert.deepEqual(row.capabilities.map((c) => [c.name, c.private]).sort(), [["hidden", true], ["x", false]]);
});

test("a requested source this host never observed is not-cached; one whose head was recorded under another URL is not-cached too (no second URL)", async () => {
  const base = scratchDir(), cacheDir = join(base, "cache");
  await discoveredMember(base, cacheDir, "r", "ssh://git@example.invalid/o/r.git", MEMBER_FILES);
  const r = await run({ v: 8, repositories: [{ source: "example.invalid/o/r" }, { source: "example.invalid/o/never" }], packages: [] }, { OATS_REMOTE_CACHE: cacheDir });
  assert.equal(r.code, 0, r.text);
  assert.deepEqual(r.envelope.result.repositories.map((x) => ({ ...x, message: typeof x.message })), [
    { source: "example.invalid/o/r", status: "incomplete", reason: "not-cached", message: "string" },
    { source: "example.invalid/o/never", status: "incomplete", reason: "not-cached", message: "string" },
  ]);
});

// ---------------------------------------------------------------------------
// §2.1: under a deployment, the ref startup itself observes (v14), read exactly and without side effects
// ---------------------------------------------------------------------------

/** One temporary global git config for several local repositories: `pairs` is [[bare, url], …]. → restore(). */
function insteadOfAll(base, pairs) {
  const cfg = join(base, "gitconfig-all");
  writeFileSync(cfg, pairs.map(([bare, url]) => `[url "${bare}"]\n\tinsteadOf = ${url}\n`).join(""));
  const saved = process.env.GIT_CONFIG_GLOBAL;
  process.env.GIT_CONFIG_GLOBAL = cfg;
  return () => { if (saved === undefined) delete process.env.GIT_CONFIG_GLOBAL; else process.env.GIT_CONFIG_GLOBAL = saved; };
}

const WS_URL = "https://example.invalid/o/ws.git";
/** A workspace host at WS_URL listing an https, an ssh and a git:-form member, each confirming membership, all
 *  discovered online by startup's own discoverWorkspace; and a deployment whose oats-local.yaml names the host.
 *  → { base, cacheDir, deployment, host, members: { https, ssh, git } (startup's rows), bares }. */
async function workspaceFixture({ local = `schemaVersion: 2\nworkspace: ${WS_URL}\n`, memberFiles = MEMBER_FILES } = {}) {
  const base = scratchDir(), cacheDir = join(base, "cache"), deployment = join(base, "parent", "deployment");
  const refs = { https: "https://example.invalid/o/h.git", ssh: "ssh://git@example.invalid/o/s.git", git: "git:example.invalid/o/g" };
  const urls = { https: refs.https, ssh: refs.ssh, git: "https://example.invalid/o/g.git" };
  const bares = {};
  const pairs = [];
  for (const kind of ["https", "ssh", "git"]) {
    const { bare } = bareRepo(base, kind, { ...memberFiles, "oats-membership.yaml": `schemaVersion: 2\nworkspace: ${WS_URL}\n` });
    bares[kind] = bare;
    pairs.push([bare, urls[kind]]);
  }
  const host = bareRepo(base, "ws", { "oats-workspace.yaml": `schemaVersion: 2\nname: acme\nmembers:\n${Object.values(refs).map((r) => `  - ${r}\n`).join("")}` });
  bares.host = host.bare;
  pairs.push([host.bare, WS_URL]);
  const restore = insteadOfAll(base, pairs);
  const session = createReadSession();
  let discovery;
  try { discovery = await discoverWorkspace(WS_URL, { remoteOptions: { cacheDir, session } }); }
  finally { restore(); await session.close(); }
  const byRef = new Map(discovery.members.map((m) => [m.ref, m]));
  const members = Object.fromEntries(Object.entries(refs).map(([kind, ref]) => [kind, byRef.get(ref)]));
  for (const m of Object.values(members)) assert.equal(m.confirmed, true, JSON.stringify(m));
  mkdirSync(deployment, { recursive: true });
  if (local !== null) writeFileSync(join(deployment, "oats-local.yaml"), local);
  return { base, cacheDir, deployment, host: { key: discovery.key, commit: discovery.commit }, members, bares };
}
const reposOf = async (f, sources, extra = {}) => {
  const r = await run({ v: 8, repositories: sources.map((source) => ({ source })), packages: [], deployment: f.deployment, ...extra }, { OATS_REMOTE_CACHE: f.cacheDir });
  assert.equal(r.code, 0, r.text);
  return r.envelope.result.repositories;
};

test("§2.1 URL parity: each declared member (https, ssh, git:) is read at the commit startup's own discovery recorded under the ref as written; the host's own key under workspace:; an undeclared key under git:<source>", async () => {
  const f = await workspaceFixture();
  const before = snapshotOf(f.cacheDir);
  const rows = await reposOf(f, ["example.invalid/o/h", "example.invalid/o/s", "example.invalid/o/g", "example.invalid/o/ws", "example.invalid/o/undeclared"]);
  assert.deepEqual(snapshotOf(f.cacheDir), before, "the read writes nothing under the cache root");
  // A head record is keyed by URL (remote.mjs:1575): a member is read at startup's commit only under the URL startup observed.
  assert.deepEqual(rows.slice(0, 3).map((x) => [x.status, x.commit]), ["https", "ssh", "git"].map((k) => ["read", f.members[k].commit]));
  assert.deepEqual([rows[3].status, rows[3].key, rows[3].commit], ["read", f.host.key, f.host.commit]);
  assert.deepEqual([rows[4].status, rows[4].reason], ["incomplete", "not-cached"]);
});

test("§2.1 the same key under another URL: an ssh member requested while only its https spelling was recorded is not-cached, never read under a second URL", async () => {
  const f = await workspaceFixture();
  // Startup observes s only as ssh://…; record its https spelling's absence by rewriting the declaration to https.
  const ws = bareRepo(f.base, "ws2", { "oats-workspace.yaml": `schemaVersion: 2\nname: acme\nmembers:\n  - https://example.invalid/o/s.git\n` });
  const restore = insteadOfAll(f.base, [[ws.bare, "https://example.invalid/o/ws2.git"]]);
  const session = createReadSession();
  try { await observeWorkspace("https://example.invalid/o/ws2.git", { remoteOptions: { cacheDir: f.cacheDir, session } }); }
  finally { restore(); await session.close(); }
  writeFileSync(join(f.deployment, "oats-local.yaml"), "schemaVersion: 2\nworkspace: https://example.invalid/o/ws2.git\n");
  const [row] = await reposOf(f, ["example.invalid/o/s"]);
  assert.deepEqual([row.status, row.reason], ["incomplete", "not-cached"]);
});

/** Run `fn` with node:fs's path-taking functions recording every path they are given (named imports see the
 *  wrappers through syncBuiltinESMExports). `onPath(path)` may act before the real call. → the recorded paths. */
async function tracingFs(fn, onPath = () => {}) {
  const names = ["readFileSync", "existsSync", "statSync", "lstatSync", "openSync", "readdirSync", "accessSync", "realpathSync", "readFile", "stat", "lstat", "open", "readdir", "access"];
  const saved = new Map(names.map((n) => [n, fs[n]]));
  const savedPromises = new Map(["readFile", "stat", "lstat", "open", "readdir", "access"].map((n) => [n, fs.promises[n]]));
  const seen = [];
  // Only outermost calls are recorded (readFileSync opens through the patched openSync), and `onPath`'s own fs calls
  // are not traced.
  let depth = 0;
  const wrap = (real) => function (path, ...rest) {
    if (depth > 0) return real.call(this, path, ...rest);
    depth += 1;
    try { const p = String(path); seen.push(p); onPath(p); } finally { depth -= 1; }
    depth += 1;
    try { return real.call(this, path, ...rest); } finally { depth -= 1; }
  };
  for (const [n, real] of saved) fs[n] = wrap(real);
  for (const [n, real] of savedPromises) fs.promises[n] = wrap(real);
  syncBuiltinESMExports();
  try { await fn(); } finally {
    for (const [n, real] of saved) fs[n] = real;
    for (const [n, real] of savedPromises) fs.promises[n] = real;
    syncBuiltinESMExports();
  }
  return seen;
}

test("§2.1 the exact local file: an absent selected oats-local.yaml with a readable, usable parent is local-missing on every row; the parent is never named, nothing is observed; startup's loadLocal still walks to it", async () => {
  const f = await workspaceFixture({ local: null });
  const parent = dirname(f.deployment);
  writeFileSync(join(parent, "oats-local.yaml"), `schemaVersion: 2\nworkspace: ${WS_URL}\n`); // usable: its host is cached and declares h
  let rows;
  const seen = await tracingFs(async () => { rows = await reposOf(f, ["example.invalid/o/h", "example.invalid/o/s"]); });
  for (const row of rows) assert.deepEqual({ ...row, message: typeof row.message }, { source: row.source, status: "incomplete", reason: "workspace-unread", fault: "local-missing", message: "string" });
  assert.deepEqual(seen.filter((p) => p.startsWith(parent) && !p.startsWith(f.deployment)), [], "nothing in the parent is named");
  // The one open of the local file (no marker check after a failed read), and the agreed lock read (v3 §7.5).
  assert.deepEqual(seen.filter((p) => p.startsWith(f.deployment)), [join(f.deployment, "oats-local.yaml"), join(f.deployment, LOCK_FILE)]);
  assert.deepEqual(seen.filter((p) => p.startsWith(f.cacheDir)), [], "nothing under the cache is read: no observation");
  assert.equal(loadLocal(f.deployment).path, join(parent, "oats-local.yaml"), "startup's own loadLocal walks up");
});

test("§2.1 the selected file removed after the request is decoded: local-missing through the one open, the parent never named", async () => {
  const f = await workspaceFixture();
  const parent = dirname(f.deployment), selected = join(f.deployment, "oats-local.yaml");
  writeFileSync(join(parent, "oats-local.yaml"), `schemaVersion: 2\nworkspace: ${WS_URL}\n`);
  let rows;
  const seen = await tracingFs(async () => { rows = await reposOf(f, ["example.invalid/o/h"]); }, (p) => { if (p === selected && existsSync(selected)) rmSync(selected); });
  assert.deepEqual([rows[0].status, rows[0].fault], ["incomplete", "local-missing"]);
  assert.deepEqual(seen.filter((p) => p.startsWith(parent) && !p.startsWith(f.deployment)), []);
});

test("§2.1 local-invalid: unparsable bytes, an invalid declaration, a workspace: ref that is no repository, and startup's legacy marker beside a read file; the marker beside an absent file is local-missing", async () => {
  const cases = [
    ["schemaVersion: [unclosed\n", "local-invalid"],
    ["schemaVersion: 2\n", "local-invalid"],
    ["schemaVersion: 2\nworkspace: \"not a repository ref\"\n", "local-invalid"],
  ];
  for (const [local, fault] of cases) {
    const f = await workspaceFixture({ local });
    const [row] = await reposOf(f, ["example.invalid/o/h"]);
    assert.deepEqual([row.status, row.reason, row.fault], ["incomplete", "workspace-unread", fault], local);
  }
  const marked = await workspaceFixture();
  writeFileSync(join(marked.deployment, "oats-config.yaml"), "legacy: true\n");
  assert.equal((await reposOf(marked, ["example.invalid/o/h"]))[0].fault, "local-invalid");
  const absent = await workspaceFixture({ local: null });
  writeFileSync(join(absent.deployment, "oats-config.yaml"), "legacy: true\n");
  assert.equal((await reposOf(absent, ["example.invalid/o/h"]))[0].fault, "local-missing");
});

test("§2.1 no side effects: the reader records no local input for oats-local.yaml and no resolved deployment; only the lock reader's own record of the lock", async () => {
  const f = await workspaceFixture();
  // What readLockIfPresent records for an absent lock (packages.mjs:171), and nothing else.
  resetLocalInputs(); activateLocalInputs();
  recordLocalInput(join(f.deployment, LOCK_FILE), null);
  const lockOnly = localRevision();
  resetLocalInputs(); activateLocalInputs();
  const calls = [];
  observeResolvedDeployment((...args) => calls.push(args), { atExit: false });
  try {
    const rows = await reposOf(f, ["example.invalid/o/h"]);
    assert.equal(rows[0].status, "read");
    assert.equal(localRevision(), lockOnly, "oats-local.yaml was not recorded");
    assert.deepEqual(calls, []);
  } finally { resetLocalInputs(); resetResolvedDeployment(); }
});

test("§2.1 a workspace host this host never cached is host-unread with host: not-cached; package rows keep their lock path", async () => {
  const f = await workspaceFixture({ local: "schemaVersion: 2\nworkspace: https://example.invalid/o/never.git\n" });
  const r = await run({ v: 8, repositories: [{ source: "example.invalid/o/h" }], packages: [{ id: "p", version: "v1" }], deployment: f.deployment }, { OATS_REMOTE_CACHE: f.cacheDir });
  const [row] = r.envelope.result.repositories;
  assert.deepEqual({ ...row, message: typeof row.message }, { source: "example.invalid/o/h", status: "incomplete", reason: "workspace-unread", fault: "host-unread", host: { reason: "not-cached" }, message: "string" });
  assert.deepEqual(r.envelope.result.packages, [{ id: "p", version: "v1", status: "not-verified", why: "no-lock", lock: join(f.deployment, LOCK_FILE) }]);
});

test("§2.1 standalone: its own key under the standalone: ref, every other requested key under git:<source>", async () => {
  const f = await workspaceFixture({ local: `schemaVersion: 2\nworkspace: ${WS_URL}\nstandalone: ssh://git@example.invalid/o/s.git\n` });
  const rows = await reposOf(f, ["example.invalid/o/s", "example.invalid/o/h"]);
  assert.deepEqual([rows[0].status, rows[0].commit], ["read", f.members.ssh.commit]);
  // h was recorded only under its https URL, which is also git:<source>'s: read.
  assert.deepEqual([rows[1].status, rows[1].commit], ["read", f.members.https.commit]);
});

test("§2.1 a moved repository: listed under its previous spelling, requested by its current key, it is read under the listed ref at startup's commit (the alias finds the ref; it confers nothing)", async () => {
  const base = scratchDir(), cacheDir = join(base, "cache"), deployment = join(base, "deployment");
  const old = "git:github.com/awebai/oats-okf", oldUrl = "https://github.com/awebai/oats-okf.git";
  const member = bareRepo(base, "moved", { ...MEMBER_FILES, "oats-membership.yaml": `schemaVersion: 2\nworkspace: ${WS_URL}\n` });
  const host = bareRepo(base, "ws", { "oats-workspace.yaml": `schemaVersion: 2\nname: acme\nmembers:\n  - ${old}\n` });
  const restore = insteadOfAll(base, [[member.bare, oldUrl], [host.bare, WS_URL]]);
  const session = createReadSession();
  let discovery;
  try { discovery = await discoverWorkspace(WS_URL, { remoteOptions: { cacheDir, session } }); }
  finally { restore(); await session.close(); }
  assert.equal(discovery.members[0].confirmed, true);
  mkdirSync(deployment);
  writeFileSync(join(deployment, "oats-local.yaml"), `schemaVersion: 2\nworkspace: ${WS_URL}\n`);
  const r = await run({ v: 8, repositories: [{ source: "github.com/oats-project/oats-okf" }], packages: [], deployment }, { OATS_REMOTE_CACHE: cacheDir });
  const [row] = r.envelope.result.repositories;
  assert.deepEqual([row.status, row.commit], ["read", discovery.members[0].commit]);
  // The row's key is the observed one, exactly startup's member row's; the request's spelling stays in `source`.
  assert.deepEqual([row.source, row.key], ["github.com/oats-project/oats-okf", discovery.members[0].key]);
});

/** Run `fn` recording every git process node:child_process spawns: its args, its directory and what is written to
 *  its stdin (cat-file --batch takes the object names there). → [{ args, cwd, stdin }]. */
async function tracingGit(fn) {
  const real = childProcess.spawn;
  const seen = [];
  childProcess.spawn = function (command, args = [], options = {}) {
    const child = real.call(this, command, args, options);
    const entry = { args: [...args].map(String), cwd: String(options.cwd ?? ""), stdin: "" };
    seen.push(entry);
    const write = child.stdin?.write;
    if (write) child.stdin.write = function (chunk, ...rest) { entry.stdin += String(chunk); return write.call(this, chunk, ...rest); };
    return child;
  };
  syncBuiltinESMExports();
  try { await fn(); } finally { childProcess.spawn = real; syncBuiltinESMExports(); }
  return seen;
}

test("§2.1 workspace: names a member (option (a)): startup follows its membership to the host; the reader gives host-invalid on every repository row, never reads the membership or the tree and never observes the second host; package rows keep their lock path", async () => {
  const f = await workspaceFixture({ local: "schemaVersion: 2\nworkspace: https://example.invalid/o/h.git\n" });
  const hostDir = join(f.cacheDir, createHash("sha256").update("example.invalid/o/ws").digest("hex"));
  // git reads blobs by object id (a path lookup lists the tree, then reads the one blob), so the member's membership
  // and the soul and capability files only an enumeration reads are named by their ids, from the member's own repository.
  const oid = (spec) => execFileSync("git", ["-C", f.bares.https, "rev-parse", spec], { encoding: "utf8" }).trim();
  const membershipBlob = oid("HEAD:oats-membership.yaml");
  const enumerated = [oid("HEAD:souls/a/soul.yaml"), oid("HEAD:capabilities/x/oats.json")];
  const names = (procs, id) => procs.some((x) => x.stdin.includes(id) || x.args.some((a) => a.includes(id)));
  const mentions = (fsPaths, procs) => ({
    secondHost: fsPaths.some((p) => p.startsWith(hostDir)) || procs.some((x) => x.cwd.startsWith(hostDir) || x.args.some((a) => a.startsWith(hostDir))),
    membership: names(procs, membershipBlob),
    enumeration: enumerated.some((id) => names(procs, id)),
  });

  // Startup's own path, offline over the same cache, follows the member to its host: the trace can see both reads.
  let startup, startupGit;
  const startupFs = await tracingFs(async () => { startupGit = await tracingGit(async () => {
    const session = createReadSession({ offline: true, readOnly: true });
    try { startup = await discoverOrStandalone(loadLocal(f.deployment).local, { deployment: f.deployment, remoteOptions: { cacheDir: f.cacheDir, session } }); }
    finally { await session.close(); }
  }); });
  assert.equal(startup.key, f.host.key, "a start follows the membership to the real host");
  assert.deepEqual(mentions(startupFs, startupGit), { secondHost: true, membership: true, enumeration: true });

  let r, git;
  const seen = await tracingFs(async () => { git = await tracingGit(async () => {
    r = await run({ v: 8, repositories: [{ source: "example.invalid/o/h" }, { source: "example.invalid/o/s" }], packages: [{ id: "p", version: "v1" }], deployment: f.deployment }, { OATS_REMOTE_CACHE: f.cacheDir });
  }); });
  assert.equal(r.code, 0, r.text);
  for (const row of r.envelope.result.repositories) {
    assert.deepEqual({ ...row, message: typeof row.message }, { source: row.source, status: "incomplete", reason: "workspace-unread", fault: "host-invalid", message: "string" });
  }
  assert.deepEqual(r.envelope.result.packages, [{ id: "p", version: "v1", status: "not-verified", why: "no-lock", lock: join(f.deployment, LOCK_FILE) }]);
  assert.deepEqual(mentions(seen, git), { secondHost: false, membership: false, enumeration: false });
});

test("member choices: a requested, read source resolves at its commit; a requested source that was not read is not-read with the matched requested key; an unrequested one is not-listed with the looked-up key", async () => {
  const base = scratchDir(), cacheDir = join(base, "cache");
  const soul = SOUL_YAML("a", "capabilities:\n  ok: { from: example.invalid/o/lib }\n  unread: { from: example.invalid/o/absent }\n  unlisted: { from: example.invalid/o/elsewhere }\n");
  const host = await discoveredMember(base, cacheDir, "r", "https://example.invalid/o/r.git", { "souls/a/soul.yaml": soul, "souls/a/AGENTS.md": "# a\n" });
  const lib = await discoveredMember(base, cacheDir, "lib", "https://example.invalid/o/lib.git", { "capabilities/ok/oats.json": JSON.stringify({ capability: "ok", version: "1.0.0" }) });
  const r = await run({ v: 8, repositories: [{ source: "example.invalid/o/r" }, { source: "example.invalid/o/lib" }, { source: "example.invalid/o/absent" }], packages: [] }, { OATS_REMOTE_CACHE: cacheDir });
  assert.equal(r.code, 0, r.text);
  const [row, libRow, absent] = r.envelope.result.repositories;
  assert.deepEqual([row.status, libRow.status, absent.status, absent.reason], ["read", "read", "incomplete", "not-cached"]);
  assert.equal(row.commit, host.commit);
  const shape = (x) => x.unresolved ? { ...x, unresolved: { ...x.unresolved, message: typeof x.unresolved.message } } : x;
  assert.deepEqual(row.souls[0].resolutions.map(shape), [
    { name: "ok", choice: { from: "example.invalid/o/lib" }, resolved: { kind: "member", repoKey: lib.key, commit: lib.commit } },
    { name: "unread", choice: { from: "example.invalid/o/absent" }, unresolved: { code: "E_NOT_A_MEMBER", reason: "not-read", repoKey: "example.invalid/o/absent", message: "string" } },
    { name: "unlisted", choice: { from: "example.invalid/o/elsewhere" }, unresolved: { code: "E_NOT_A_MEMBER", reason: "not-listed", repoKey: "example.invalid/o/elsewhere", message: "string" } },
  ]);
});

test("items: a repository row over 4 096 items (souls, capabilities, resolutions, problems, skipped) is over-budget; at 4 096 the ordinary row", async () => {
  const soulWith = (n) => SOUL_YAML("s", `capabilities:\n${Array.from({ length: n }, (_, i) => `  k${i}: off\n`).join("")}`);
  const rowOf = async (n) => {
    const base = scratchDir(), cacheDir = join(base, "cache");
    await discoveredMember(base, cacheDir, "r", "https://example.invalid/o/r.git", { "souls/s/soul.yaml": soulWith(n), "souls/s/AGENTS.md": "# s\n" });
    const r = await run({ v: 8, repositories: [{ source: "example.invalid/o/r" }], packages: [] }, { OATS_REMOTE_CACHE: cacheDir });
    assert.equal(r.code, 0, r.text);
    return r.envelope.result.repositories[0];
  };
  const at = await rowOf(4095); // 1 soul + 4 095 resolutions
  assert.equal(at.status, "read");
  assert.equal(at.souls[0].resolutions.length, 4095);
  assert.deepEqual(await rowOf(4096), { source: "example.invalid/o/r", status: "incomplete", reason: "over-budget", limit: { name: "items", value: 4096 } });
});

test("path-bytes: a repository row returning a path over 1 024 bytes (a capability directory with a long name) is over-budget; at 1 024 the ordinary row", async () => {
  const rowOf = async (dirBytes) => {
    const base = scratchDir(), cacheDir = join(base, "cache"), bare = join(base, "r.git");
    git(base, "init", "-q", "--bare", "-b", "main", bare);
    const blob = (text) => execFileSync("git", ["--git-dir", bare, "hash-object", "-w", "--stdin"], { input: text }).toString().trim();
    const tree = (entries) => execFileSync("git", ["--git-dir", bare, "mktree"], { input: entries.map((e) => `${e}\n`).join("") }).toString().trim();
    const cap = tree([`100644 blob ${blob(JSON.stringify({ capability: "c", version: "1.0.0" }))}\toats.json`]);
    const root = tree([`040000 tree ${tree([`040000 tree ${cap}\t${"x".repeat(dirBytes)}`])}\tcapabilities`]);
    const commit = execFileSync("git", ["--git-dir", bare, "commit-tree", root, "-m", "c"], { env: GIT_ENV }).toString().trim();
    git(base, "--git-dir", bare, "update-ref", "refs/heads/main", commit);
    const restore = insteadOf(base, bare, ["https://example.invalid/o/r.git"]);
    const session = createReadSession();
    try { await observeRemote("https://example.invalid/o/r.git", { cacheDir, session }); }
    finally { restore(); await session.close(); }
    const r = await run({ v: 8, repositories: [{ source: "example.invalid/o/r" }], packages: [] }, { OATS_REMOTE_CACHE: cacheDir });
    assert.equal(r.code, 0, r.text);
    return r.envelope.result.repositories[0];
  };
  const at = await rowOf(1024 - "capabilities/".length);
  assert.equal(at.status, "read");
  assert.equal(Buffer.byteLength(at.capabilities[0].path), 1024);
  assert.deepEqual(await rowOf(1025 - "capabilities/".length), { source: "example.invalid/o/r", status: "incomplete", reason: "over-budget", limit: { name: "path-bytes", value: 1024 } });
});

test("an invalid lock: a repository soul's package choice is the lock's own E_LOCK_SCHEMA (never no-lock); its member choice keeps the resolver's answer, which reads the lock only for a hint", async () => {
  const soul = SOUL_YAML("a", "capabilities:\n  x: { from: here }\n  pk: { from: package }\n");
  const f = await workspaceFixture({ memberFiles: { "souls/a/soul.yaml": soul, "souls/a/AGENTS.md": "# a\n", "capabilities/x/oats.json": JSON.stringify({ capability: "x", version: "1.0.0" }) } });
  writeFileSync(join(f.deployment, LOCK_FILE), "{ not json");
  const [row] = await reposOf(f, ["example.invalid/o/h"]);
  assert.equal(row.status, "read");
  const shape = (x) => x.unresolved ? { ...x, unresolved: { ...x.unresolved, message: typeof x.unresolved.message } } : x;
  assert.deepEqual(row.souls[0].resolutions.map(shape), [
    { name: "x", choice: { from: "here" }, resolved: { kind: "member", repoKey: row.key, commit: row.commit } },
    { name: "pk", choice: { from: "package" }, unresolved: { code: "E_LOCK_SCHEMA", reason: null, message: "string" } },
  ]);
});

test("in a child process with no git on PATH: a cached repository's row is git-failed with start ENOENT, not a refusal and not a pass", async () => {
  const base = scratchDir(), cacheDir = join(base, "cache"), emptyBin = join(base, "bin");
  await discoveredMember(base, cacheDir, "r", "https://example.invalid/o/r.git", MEMBER_FILES);
  mkdirSync(emptyBin);
  const module = fileURLToPath(new URL("../lib/org-source-read.mjs", import.meta.url));
  const driver = `import { entry } from ${JSON.stringify(module)}; process.exitCode = await entry({ stdin: process.stdin, stdout: process.stdout, env: process.env });`;
  const child = spawnSync(process.execPath, ["--input-type=module", "-e", driver], {
    input: JSON.stringify({ v: 8, repositories: [{ source: "example.invalid/o/r" }], packages: [] }),
    cwd: "/", env: { PATH: emptyBin, HOME: scratchDir(), OATS_REMOTE_CACHE: cacheDir, NODE_DISABLE_COMPILE_CACHE: "1" }, encoding: "utf8",
  });
  assert.equal(child.status, 0, child.stderr);
  assert.equal(child.stderr, "");
  const [row] = JSON.parse(child.stdout).result.repositories;
  assert.deepEqual({ ...row, message: typeof row.message }, { source: "example.invalid/o/r", status: "incomplete", reason: "git-failed", status_code: null, signal: null, start: "ENOENT", message: "string" });
});

// ---------------------------------------------------------------------------
// The workspace host's faults through the callable entry (v17 §2.1 item 4), driven by real git: a git on PATH that
// fails one way, or none at all, in a child process as the guard runs the entry.
// ---------------------------------------------------------------------------

const REAL_GIT = execFileSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).trim();
/** A directory holding a `git` that runs `action` (sh) when its arguments match `when` (a sh case pattern over
 *  "$*"), and is the host's real git otherwise. → the directory, for PATH. */
function fakeGit(base, when, action) {
  const bin = mkdtempSync(join(base, "bin-"));
  writeFileSync(join(bin, "git"), `#!/bin/sh\ncase "$*" in\n  ${when}) ${action} ;;\nesac\nexec ${JSON.stringify(REAL_GIT)} "$@"\n`, { mode: 0o755 });
  return bin;
}
/** The entry run in a child as the guard runs it, with `path` as its whole PATH. → { status, stdout, stderr }. */
function entryInChild(request, { path, cacheDir }) {
  const module = fileURLToPath(new URL("../lib/org-source-read.mjs", import.meta.url));
  const driver = `import { entry } from ${JSON.stringify(module)};
entry({ stdin: process.stdin, stdout: process.stdout, env: process.env }).then((code) => { process.exitCode = code; }, () => { process.stderr.write("rejected\\n"); process.exitCode = 70; });`;
  return spawnSync(process.execPath, ["--input-type=module", "-e", driver], {
    input: JSON.stringify(request), cwd: "/", env: { PATH: path, HOME: scratchDir(), OATS_REMOTE_CACHE: cacheDir, NODE_DISABLE_COMPILE_CACHE: "1" }, encoding: "utf8",
  });
}

/** A workspace host at WS_URL whose work tree `build(work)` lays out, cached by an ordinary session that reads its
 *  head and attempts its oats-workspace.yaml (as startup would, whatever the file turns out to be); with a
 *  deployment naming it. `exec` builds the cache (a partial one when it reports a git that keeps one).
 *  → { base, cacheDir, deployment }. */
async function hostWith(build, { exec, allowFilter = false } = {}) {
  const base = scratchDir(), cacheDir = join(base, "cache"), deployment = join(base, "deployment");
  const bare = join(base, "ws.git"), work = join(base, "ws-work");
  git(base, "init", "-q", "--bare", "-b", "main", bare);
  if (allowFilter) git(base, "-C", bare, "config", "uploadpack.allowFilter", "true");
  git(base, "init", "-q", "-b", "main", work);
  build(work);
  git(work, "add", "-A"); git(work, "commit", "-q", "-m", "c"); git(work, "push", "-q", bare, "HEAD:main");
  const restore = insteadOf(base, bare, [WS_URL]);
  const session = createReadSession();
  try {
    const options = { cacheDir, session, ...(exec ? { exec } : {}) };
    const obs = await observeRemote(WS_URL, options);
    try { await readRemoteFile(WS_URL, obs.commit, "oats-workspace.yaml", options); } catch (error) { if (!isRefusal(error)) throw error; }
  } finally { restore(); await session.close(); }
  mkdirSync(deployment);
  writeFileSync(join(deployment, "oats-local.yaml"), `schemaVersion: 2\nworkspace: ${WS_URL}\n`);
  return { base, cacheDir, deployment };
}
const isRefusal = (error) => typeof error?.code === "string" && /^E_[A-Z0-9_]{1,62}$/.test(error.code);
const gitReporting = (version) => (args, opts) => (args[0] === "--version" ? Promise.resolve({ stdout: Buffer.from(`git version ${version}\n`), stderr: Buffer.alloc(0) }) : runGit(args, opts));
const WS_YAML = "schemaVersion: 2\nname: acme\nmembers:\n  - https://example.invalid/o/h.git\n";

// The rows every host fault gives: every repository row incomplete, `workspace-unread`, with the fault; a `host` only
// with `host-unread`, holding the §4.2 projection and no text (the untrusted message is the row's own).
const hostRequest = (deployment) => ({ v: 8, repositories: [{ source: "example.invalid/o/h" }, { source: "example.invalid/o/s" }], packages: [], deployment });
function hostRows(c, fault, host) {
  assert.equal(c.status, 0, c.stderr);
  assert.equal(c.stderr, "");
  const { repositories, packages } = JSON.parse(c.stdout).result;
  assert.deepEqual(packages, []);
  for (const row of repositories) {
    assert.deepEqual({ ...row, message: typeof row.message }, { source: row.source, status: "incomplete", reason: "workspace-unread", fault, ...(host ? { host } : {}), message: "string" });
  }
  return repositories;
}

test("host-unread through the callable: the host's git failure is git-failed with its normalized diagnostics (exit 128; exit 1, outside 2..255, all null; a signal; no git to start)", async () => {
  const f = await workspaceFixture();
  const gitFailed = (diagnostics) => ({ reason: "git-failed", status_code: null, signal: null, start: null, ...diagnostics });
  for (const [path, host] of [
    [fakeGit(f.base, "*--version*", "exit 128"), gitFailed({ status_code: 128 })],
    [fakeGit(f.base, "*--version*", "exit 1"), gitFailed({})],
    [fakeGit(f.base, "*--version*", "kill -9 $$"), gitFailed({ signal: "SIGKILL" })],
    [mkdtempSync(join(f.base, "no-git-")), gitFailed({ start: "ENOENT" })],
  ]) hostRows(entryInChild(hostRequest(f.deployment), { path, cacheDir: f.cacheDir }), "host-unread", host);
});

test("host-unread through the callable: a partial host cache under a git older than it needs is old-git with the git's version", async () => {
  const h = await hostWith((w) => writeFileSync(join(w, "oats-workspace.yaml"), WS_YAML), { exec: gitReporting("2.45.0"), allowFilter: true });
  const rows = hostRows(entryInChild(hostRequest(h.deployment), { path: fakeGit(h.base, "--version", 'echo "git version 2.40.0"; exit 0'), cacheDir: h.cacheDir }), "host-unread", { reason: "old-git", git_version: "2.40.0" });
  assert.match(rows[0].message, /partial cache/);
});

test("host-unread through the callable: a host read the clock ended is timeout (a git that outlasts GIT_TIMEOUT_MS)", async () => {
  const f = await workspaceFixture();
  hostRows(entryInChild(hostRequest(f.deployment), { path: fakeGit(f.base, "*--version*", "exec /bin/sleep 60"), cacheDir: f.cacheDir }), "host-unread", { reason: "timeout" });
});

test("host-invalid through the callable: a malformed oats-workspace.yaml, one over the file budget, and one that is a symlink; no host", async () => {
  for (const [build, code, message] of [
    [(w) => writeFileSync(join(w, "oats-workspace.yaml"), "schemaVersion: [unclosed\n"), "E_WORKSPACE_SCHEMA", /invalid portable YAML/],
    [(w) => writeFileSync(join(w, "oats-workspace.yaml"), `${WS_YAML}#${"x".repeat(4 * 1024 * 1024)}\n`), "E_REMOTE_FILE_OVERSIZE", /bytes \(budget 4194304\)/],
    [(w) => { writeFileSync(join(w, "real.yaml"), WS_YAML); symlinkSync("real.yaml", join(w, "oats-workspace.yaml")); }, "E_REMOTE_TREE_UNSAFE", /is a symlink/],
  ]) {
    const h = await hostWith(build);
    // The branch, by its code: the host read the entry makes (offline, read-only, this cache) refuses with it.
    const session = createReadSession({ offline: true, readOnly: true });
    try { await assert.rejects(observeWorkspace(WS_URL, { remoteOptions: { cacheDir: h.cacheDir, session } }), (error) => error.code === code); }
    finally { await session.close(); }
    const rows = hostRows(entryInChild(hostRequest(h.deployment), { path: process.env.PATH, cacheDir: h.cacheDir }), "host-invalid", null);
    assert.match(rows[0].message, message);
  }
});

test("host-unread through the callable: another refusal of the host read (a failure git's words do not classify, not cancelled) is the default unreadable, never unknown", async () => {
  // An offline host read refuses only with E_REPO_REF, E_WORKSPACE_SCHEMA, E_REMOTE_FILE_OVERSIZE, E_REMOTE_TREE_UNSAFE
  // or E_REMOTE_UNREADABLE (observeWorkspace; E_REMOTE_PATH_MISSING becomes its not-a-host schema refusal); the
  // reachable unmapped one is E_REMOTE_UNREADABLE with reason unknown and no `cancelled`.
  const f = await workspaceFixture();
  for (const op of ["ls-tree", "cat-file"]) {
    hostRows(entryInChild(hostRequest(f.deployment), { path: fakeGit(f.base, `*${op}*`, "echo oddity >&2; exit 3"), cacheDir: f.cacheDir }), "host-unread", { reason: "unreadable" });
  }
});

test("a host read cancelled (SIGTERM while the host's git runs) aborts the callable: no envelope, no rows, a rejection (exit 70 at a stand-in guard)", async () => {
  const f = await workspaceFixture();
  const marker = join(f.base, "host-git-started");
  const path = fakeGit(f.base, "*--version*", `echo $$ > ${JSON.stringify(marker)}; exec /bin/sleep 60`);
  const module = fileURLToPath(new URL("../lib/org-source-read.mjs", import.meta.url));
  const driver = `import { entry } from ${JSON.stringify(module)};
entry({ stdin: process.stdin, stdout: process.stdout, env: process.env }).then((code) => { process.exitCode = code; }, () => { process.stderr.write("rejected\\n"); process.exitCode = 70; });`;
  const child = spawn(process.execPath, ["--input-type=module", "-e", driver], { cwd: "/", env: { PATH: path, HOME: scratchDir(), OATS_REMOTE_CACHE: f.cacheDir }, stdio: ["pipe", "pipe", "pipe"] });
  let stdout = "", stderr = "";
  child.stdout.on("data", (d) => { stdout += d; });
  child.stderr.on("data", (d) => { stderr += d; });
  child.stdin.end(JSON.stringify(hostRequest(f.deployment)));
  let gitPid = NaN;
  while (!Number.isInteger(gitPid)) { await new Promise((resolve) => setTimeout(resolve, 50)); gitPid = existsSync(marker) ? Number.parseInt(readFileSync(marker, "utf8"), 10) : NaN; }
  child.kill("SIGTERM");
  const [code, signal] = await once(child, "exit");
  assert.throws(() => process.kill(gitPid, 0), { code: "ESRCH" }, "the host's git was ended with the entry");
  assert.equal(signal, null, "the entry handled the signal");
  assert.equal(code, 70);
  assert.equal(stdout, "");
  assert.equal(stderr, "rejected\n");
});

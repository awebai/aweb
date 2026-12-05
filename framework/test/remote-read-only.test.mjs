/** The read-only offline session (lib/remote.mjs, READ-ONLY): `createReadSession({ offline: true, readOnly: true })`
 *  reads what this host's cache holds and changes nothing under the cache root: no file, directory, lock, mark,
 *  record, touch, removal or repair. What is missing, corrupt or damaged is left as it is and read as not there.
 *  Each case keeps the exact files, bytes and times of the cache root, made read-only, with the remote gone;
 *  each also runs through the ordinary offline session, which shows the write the read-only one does not make. */
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { SMALL_BLOB_LIMIT, createReadSession, factObservation, gitVersion, keepsPartialCache, memoAtCommit, observeRemote, readRemoteFile, runGit, treeVerification } from "../lib/remote.mjs";
import { LOCK_FILE, LOCK_VERSION, readLockIfPresent } from "../lib/packages.mjs";
import { activateLocalInputs, resetLocalInputs } from "../lib/local-inputs.mjs";

const GIT_ENV = { ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t" };
const git = (cwd, ...args) => execFileSync("git", args, { cwd, env: GIT_ENV, stdio: ["pipe", "pipe", "pipe"] }).toString("utf8").trim();
const roots = [];
function scratch() { const d = mkdtempSync(join(tmpdir(), "oats-read-only-")); roots.push(d); return d; }
test.after(() => { for (const d of roots) { writable(d); rmSync(d, { recursive: true, force: true }); } });

function repo(base, files) {
  const bare = join(base, "a.git"), work = join(base, "a-work");
  git(base, "init", "-q", "--bare", "-b", "main", bare);
  git(base, "init", "-q", "-b", "main", work);
  for (const [rel, body] of Object.entries(files)) { mkdirSync(join(work, rel, ".."), { recursive: true }); writeFileSync(join(work, rel), body); }
  git(work, "add", "-A"); git(work, "commit", "-q", "-m", "c"); git(work, "push", "-q", bare, "HEAD:main");
  return { bare, commit: git(work, "rev-parse", "HEAD") };
}

/** Every entry under root: path, type, size, mode, mtime, ctime and a regular file's bytes. */
function snapshot(root) {
  if (!existsSync(root)) return null;
  const out = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      const p = join(dir, name), s = lstatSync(p);
      const bytes = s.isFile() ? createHash("sha256").update(readFileSync(p)).digest("hex") : null;
      out.push([p.slice(root.length), s.mode, s.size, s.mtimeMs, s.ctimeMs, bytes]);
      if (s.isDirectory()) walk(p);
    }
  };
  out.push(["", statSync(root).mode, null, statSync(root).mtimeMs, statSync(root).ctimeMs, null]);
  walk(root);
  return out;
}
function setMode(root, file, dir) {
  if (!existsSync(root)) return;
  const walk = (p) => { const s = lstatSync(p); if (s.isSymbolicLink()) return; if (s.isDirectory()) { chmodSync(p, dir); for (const n of readdirSync(p)) walk(join(p, n)); } else chmodSync(p, file); };
  walk(root);
}
const readOnlyTree = (root) => setMode(root, 0o444, 0o555);
function writable(root) { setMode(root, 0o644, 0o755); }

/** A git runner that records every call, so a test can see no git reaches a remote. */
function watched() {
  const calls = [];
  const exec = (args, opts) => { calls.push(args); return runGit(args, opts); };
  const verb = (args) => args.find((a, i) => !a.startsWith("-") && args[i - 1] !== "-C" && args[i - 1] !== "-c") ?? args[0];
  return { exec, calls, reached: () => calls.map(verb).filter((v) => v === "ls-remote" || v === "fetch" || v === "clone") };
}
const readOnly = () => createReadSession({ offline: true, readOnly: true });
const text = (file) => Buffer.from(file.bytes).toString("utf8");
const reason = (r) => (e) => { assert.equal(e.code, "E_REMOTE_UNREADABLE"); assert.equal(e.details.reason, r); return true; };

/** A cache that observed the repository and read a.txt; then the remote is moved away, so nothing could be fetched. */
/** A git runner whose version probe answers `version`; every other git call is the real one. */
const gitReporting = (version) => (args, opts) => (args[0] === "--version" ? Promise.resolve({ stdout: Buffer.from(`git version ${version}\n`), stderr: Buffer.alloc(0) }) : runGit(args, opts));

async function cached(files = { "a.txt": "one\n", "b.txt": "two\n" }, { partial = false } = {}) {
  const base = scratch(), r = repo(base, files), cacheDir = join(base, "cache");
  // A local bare remote serves a filtered (partial) fetch only when it allows filters. The build's version probe
  // reports PARTIAL_FETCH_GIT, so a host git older than that (which filters, but has no GIT_NO_LAZY_FETCH) builds a
  // partial cache too; every git it runs is the host's own.
  if (partial) git(base, "-C", r.bare, "config", "uploadpack.allowFilter", "true");
  const build = partial ? { exec: gitReporting("2.45.0") } : {};
  const live = await observeRemote(r.bare, { cacheDir, session: createReadSession(), ...build });
  await readRemoteFile(r.bare, live.commit, "a.txt", { cacheDir, session: createReadSession(), ...build });
  renameSync(r.bare, `${r.bare}-gone`);
  const entry = readdirSync(cacheDir).map((n) => join(cacheDir, n)).find((p) => existsSync(join(p, "HEAD")));
  return { base, url: r.bare, commit: live.commit, cacheDir, entry };
}
/** Run `read` twice and require it to change nothing under the cache root: first with the root writable, where
 *  any write it attempted would land and show, then with the root read-only (as an unprivileged user), where it
 *  must still answer. A read-only root alone would hide an attempted write that fails quietly. */
async function unchanged(cacheDir, read) {
  const writableBefore = snapshot(cacheDir);
  try { await read(); } finally { assert.deepEqual(snapshot(cacheDir), writableBefore, "the read-only session changed the writable cache root"); }
  readOnlyTree(cacheDir);
  const before = snapshot(cacheDir);
  try { await read(); } finally { assert.deepEqual(snapshot(cacheDir), before, "the read-only session changed the read-only cache root"); writable(cacheDir); }
}

test("the read-only root test runs unprivileged: a privileged user would write through it", () => {
  assert.notEqual(process.getuid?.(), 0);
});

test("read-only needs offline, is true or false, and is off by default", () => {
  assert.throws(() => createReadSession({ readOnly: true }), /readOnly needs offline/);
  assert.throws(() => createReadSession({ offline: true, readOnly: "yes" }), /readOnly must be true or false/);
  assert.equal(createReadSession().readOnly, false);
  assert.equal(createReadSession({ offline: true }).readOnly, false);
});

test("read-only, full cache: the observed head and its file are read, with no remote git and every git without optional locks, and the cache root is unchanged", async () => {
  const c = await cached();
  const w = watched();
  await unchanged(c.cacheDir, async () => {
    const session = readOnly();
    const seen = await observeRemote(c.url, { cacheDir: c.cacheDir, exec: w.exec, session });
    assert.equal(seen.commit, c.commit);
    assert.equal(text(await readRemoteFile(c.url, seen.commit, "a.txt", { cacheDir: c.cacheDir, exec: w.exec, session })), "one\n");
    session.close();
  });
  assert.deepEqual(w.reached(), []);
  // Every git that reads the cache repo runs without optional locks; the only other call is the version probe.
  const repoCalls = w.calls.filter((args) => args.includes("-C"));
  assert.ok(repoCalls.length > 0 && repoCalls.every((args) => args[0] === "--no-optional-locks"), JSON.stringify(w.calls));
  assert.deepEqual(w.calls.filter((args) => !args.includes("-C")), [["--version"]]);
});

test("read-only, partial cache: a file the cache does not hold is not-cached, nothing is fetched, and the root is unchanged", async () => {
  const c = await cached();
  const w = watched();
  await unchanged(c.cacheDir, async () => {
    const missing = await readRemoteFile(c.url, c.commit, "b.txt", { cacheDir: c.cacheDir, exec: w.exec, session: readOnly() }).then((file) => ({ file }), (error) => ({ error }));
    // (A git that cannot keep a partial cache fetched whole: then the file is there, and read.)
    if (missing.error) assert.ok(reason("not-cached")(missing.error));
    else assert.equal(text(missing.file), "two\n");
  });
  assert.deepEqual(w.reached(), []);
});

test("read-only, absent cache: not-cached, and no cache root is made", async () => {
  const base = scratch(), r = repo(base, { "a.txt": "one\n" }), cacheDir = join(base, "none");
  await assert.rejects(observeRemote(r.bare, { cacheDir, session: readOnly() }), reason("not-cached"));
  assert.equal(existsSync(cacheDir), false);
});

test("read-only, corrupt observation record: kept as it is and answered as not observed, with the corruption in its diagnostic; the ordinary offline session removes it", async () => {
  const c = await cached();
  const records = join(c.cacheDir, ".observed"), file = join(records, readdirSync(records)[0]);
  writeFileSync(file, "{");
  await unchanged(c.cacheDir, () => assert.rejects(observeRemote(c.url, { cacheDir: c.cacheDir, session: readOnly() }), (e) => reason("not-cached")(e) && e.details.corrupt === true && /does not parse/.test(e.message)));
  assert.equal(readFileSync(file, "utf8"), "{");
  // The distinguishing negative: the ordinary offline session removes the corrupt record.
  await assert.rejects(observeRemote(c.url, { cacheDir: c.cacheDir, session: createReadSession({ offline: true }) }), reason("not-cached"));
  assert.equal(existsSync(file), false);
});

test("read-only, parsed cache: an intact entry is not touched, a corrupt one is kept, and nothing is written; the ordinary session touches, removes and writes", async () => {
  const c = await cached();
  const opts = (session) => ({ cacheDir: c.cacheDir, session });
  await memoAtCommit(c.url, c.commit, "kept", () => ({ n: 1 }), opts(createReadSession()));
  await memoAtCommit(c.url, c.commit, "corrupt", () => ({ n: 2 }), opts(createReadSession()));
  const parsed = join(c.cacheDir, ".parsed"), fp = join(parsed, readdirSync(parsed)[0]);
  const entries = () => readdirSync(fp).sort();
  assert.equal(entries().length, 2);
  // Make one entry corrupt: the one whose JSON names the item "corrupt".
  const corrupt = join(fp, entries().find((n) => readFileSync(join(fp, n), "utf8").includes('"item":"corrupt"')));
  writeFileSync(corrupt, "{");
  const old = new Date("2020-01-01T00:00:00Z");
  for (const n of entries()) { const p = join(fp, n); execFileSync("touch", ["-t", "202001010000", p]); }
  await unchanged(c.cacheDir, async () => {
    const session = readOnly();
    assert.deepEqual(await memoAtCommit(c.url, c.commit, "kept", () => ({ n: 9 }), opts(session)), { n: 9 }, "read-only computes, without the parsed cache");
    assert.deepEqual(await memoAtCommit(c.url, c.commit, "corrupt", () => ({ n: 8 }), opts(session)), { n: 8 });
    assert.deepEqual(await memoAtCommit(c.url, c.commit, "new", () => ({ n: 7 }), opts(session)), { n: 7 });
  });
  assert.equal(readFileSync(corrupt, "utf8"), "{");
  // The distinguishing negative: the ordinary offline session touches the intact entry, removes the corrupt one and writes the new one.
  const session = createReadSession({ offline: true });
  await memoAtCommit(c.url, c.commit, "kept", () => ({ n: 9 }), opts(session));
  await memoAtCommit(c.url, c.commit, "corrupt", () => ({ n: 8 }), opts(session));
  const kept = entries().map((n) => join(fp, n)).find((p) => readFileSync(p, "utf8").includes('"item":"kept"'));
  assert.ok(statSync(kept).mtimeMs > old.getTime());
  assert.ok(entries().every((n) => readFileSync(join(fp, n), "utf8") !== "{"), "the corrupt entry was rewritten or removed");
});

test("read-only, damage mark present: damaged, the mark and repository left as they are; the ordinary offline session reads it as a commit not held", async () => {
  const c = await cached();
  writeFileSync(join(c.entry, "oats-damaged"), "found earlier\n");
  await unchanged(c.cacheDir, () => assert.rejects(readRemoteFile(c.url, c.commit, "a.txt", { cacheDir: c.cacheDir, session: readOnly() }), reason("damaged")));
  assert.equal(readFileSync(join(c.entry, "oats-damaged"), "utf8"), "found earlier\n");
  await assert.rejects(readRemoteFile(c.url, c.commit, "a.txt", { cacheDir: c.cacheDir, session: createReadSession({ offline: true }) }), reason("not-cached"));
});

test("read-only, a commit held without its tree: the read fails as cache damage and writes no mark; the ordinary offline session marks the repository", async () => {
  const c = await cached();
  const body = git(c.entry, "cat-file", "commit", c.commit);
  // The cache keeps the commit object alone: its packs and every other loose object go.
  rmSync(join(c.entry, "objects", "pack"), { recursive: true, force: true });
  mkdirSync(join(c.entry, "objects", "pack"));
  for (const d of readdirSync(join(c.entry, "objects")).filter((n) => /^[0-9a-f]{2}$/.test(n))) rmSync(join(c.entry, "objects", d), { recursive: true, force: true });
  assert.equal(execFileSync("git", ["-C", c.entry, "hash-object", "-t", "commit", "-w", "--stdin", "--literally"], { input: `${body}\n` }).toString().trim(), c.commit);
  await unchanged(c.cacheDir, () => assert.rejects(readRemoteFile(c.url, c.commit, "a.txt", { cacheDir: c.cacheDir, session: readOnly() }), reason("cache")));
  assert.equal(existsSync(join(c.entry, "oats-damaged")), false);
  await assert.rejects(readRemoteFile(c.url, c.commit, "a.txt", { cacheDir: c.cacheDir, session: createReadSession({ offline: true }) }), reason("cache"));
  assert.equal(existsSync(join(c.entry, "oats-damaged")), true);
});

test("read-only, unverified package tree: holds() is false and record() writes nothing; the ordinary session records", async () => {
  const c = await cached();
  const digest = `sha256-${"0".repeat(64)}`;
  await unchanged(c.cacheDir, async () => {
    const v = treeVerification(c.url, c.commit, "", digest, { cacheDir: c.cacheDir, session: readOnly() });
    assert.equal(v.holds(), false);
    assert.equal(v.record(), false);
  });
  assert.equal(existsSync(join(c.cacheDir, ".verified")), false);
  const ordinary = treeVerification(c.url, c.commit, "", digest, { cacheDir: c.cacheDir, session: createReadSession({ offline: true }) });
  assert.equal(ordinary.record(), true);
  assert.equal(existsSync(join(c.cacheDir, ".verified")), true);
});

test("the lock is read without a write: readLockIfPresent on an explicit deployment, present or absent, with input recording active, changes nothing there", async () => {
  const deployment = scratch(), empty = scratch();
  writeFileSync(join(deployment, LOCK_FILE), JSON.stringify({ lockfileVersion: LOCK_VERSION, packages: {} }, null, 2) + "\n");
  activateLocalInputs();
  try {
    await unchanged(deployment, () => assert.deepEqual(readLockIfPresent(deployment), { lockfileVersion: LOCK_VERSION, packages: {} }));
    await unchanged(empty, () => assert.equal(readLockIfPresent(empty), null));
  } finally { resetLocalInputs(); }
});

test("read-only, corrupt verification record: kept as it is and answered as not verified; the ordinary session removes it", async () => {
  const c = await cached();
  const digest = `sha256-${"1".repeat(64)}`;
  assert.equal(treeVerification(c.url, c.commit, "", digest, { cacheDir: c.cacheDir, session: createReadSession() }).record(), true);
  const records = join(c.cacheDir, ".verified"), file = join(records, readdirSync(records)[0]);
  writeFileSync(file, "{");
  await unchanged(c.cacheDir, () => assert.equal(treeVerification(c.url, c.commit, "", digest, { cacheDir: c.cacheDir, session: readOnly() }).holds(), false));
  assert.equal(readFileSync(file, "utf8"), "{");
  // The distinguishing negative: the ordinary session's holds() removes the corrupt record.
  assert.equal(treeVerification(c.url, c.commit, "", digest, { cacheDir: c.cacheDir, session: createReadSession({ offline: true }) }).holds(), false);
  assert.equal(existsSync(file), false);
});

test("read-only, an intact parsed-cache entry: the read computes from the cache repo and the entry's time is untouched; the ordinary session's hit touches it", async () => {
  const c = await cached();
  const opts = (session) => ({ cacheDir: c.cacheDir, session });
  await memoAtCommit(c.url, c.commit, "kept", () => ({ n: 1 }), opts(createReadSession()));
  const parsed = join(c.cacheDir, ".parsed"), fp = join(parsed, readdirSync(parsed)[0]), entry = join(fp, readdirSync(fp)[0]);
  execFileSync("touch", ["-t", "202001010000", entry]);
  const then = statSync(entry).mtimeMs;
  await unchanged(c.cacheDir, async () => assert.deepEqual(await memoAtCommit(c.url, c.commit, "kept", () => ({ n: 2 }), opts(readOnly())), { n: 2 }));
  assert.equal(statSync(entry).mtimeMs, then);
  assert.deepEqual(await memoAtCommit(c.url, c.commit, "kept", () => ({ n: 3 }), opts(createReadSession({ offline: true }))), { n: 1 });
  assert.ok(statSync(entry).mtimeMs > then);
});

test("read-only, a fact record that does not parse under a positive maxAge: kept as it is and not reused; the ordinary session removes it", async () => {
  const c = await cached();
  const opts = (session) => ({ cacheDir: c.cacheDir, session });
  factObservation(opts(createReadSession()), "gh-login", ["host"]).record("someone");
  const facts = join(c.cacheDir, ".observed-facts"), file = join(facts, readdirSync(facts)[0]);
  writeFileSync(file, "{");
  await unchanged(c.cacheDir, () => assert.equal(factObservation(opts(createReadSession({ offline: true, readOnly: true, maxAge: 1 })), "gh-login", ["host"]).reuse(), undefined));
  assert.equal(readFileSync(file, "utf8"), "{");
  // The distinguishing negative: the ordinary session's reuse removes the corrupt record.
  assert.equal(factObservation(opts(createReadSession({ offline: true, maxAge: 1 })), "gh-login", ["host"]).reuse(), undefined);
  assert.equal(existsSync(file), false);
});

test("read-only, a partial cache under a git older than PARTIAL_FETCH_GIT: answered as old-git, never as a commit the cache does not hold; the ordinary offline session says not cached", async (t) => {
  const big = "x".repeat(SMALL_BLOB_LIMIT + 1);
  const c = await cached({ "a.txt": "one\n", "big.bin": big }, { partial: true });
  // The cache is filtered, not only labelled so: a promisor pack, its promisor remote and filter, and the one blob
  // over the filter's limit absent from it.
  const inCache = (...args) => execFileSync("git", ["-C", c.entry, ...args], { env: { ...process.env, GIT_NO_LAZY_FETCH: "1" } }).toString("utf8").trim();
  assert.equal(inCache("config", "--get", "oats.fetch"), "partial");
  assert.equal(readdirSync(join(c.entry, "objects", "pack")).some((f) => f.endsWith(".promisor")), true);
  assert.equal(inCache("config", "--get", "remote.origin.promisor"), "true");
  assert.equal(inCache("config", "--get", "remote.origin.partialclonefilter"), `blob:limit=${SMALL_BLOB_LIMIT / 1024}k`);
  const bigBlob = execFileSync("git", ["hash-object", "--stdin"], { input: big }).toString("utf8").trim();
  assert.deepEqual(inCache("rev-list", "--objects", "--missing=print", c.commit).split("\n").filter((l) => l.startsWith("?")), [`?${bigBlob}`]);
  // The read runs the host's own git when it is older than PARTIAL_FETCH_GIT; a newer host's probe answers 2.40.0.
  const host = await gitVersion();
  const hostIsOld = !keepsPartialCache(host);
  const reading = () => (hostIsOld ? runGit : gitReporting("2.40.0"));
  const version = hostIsOld ? host.text : "2.40.0";
  t.diagnostic(`host git ${host.text}: the read runs ${hostIsOld ? "the host's git" : "a probe answering 2.40.0"}`);
  await unchanged(c.cacheDir, () => assert.rejects(readRemoteFile(c.url, c.commit, "a.txt", { cacheDir: c.cacheDir, session: readOnly(), exec: reading() }),
    (e) => reason("old-git")(e) && e.details.version === version && /2\.45/.test(e.message)));
  // The distinguishing negative: today's offline answer reports the old git as a commit not held.
  await assert.rejects(readRemoteFile(c.url, c.commit, "a.txt", { cacheDir: c.cacheDir, session: createReadSession({ offline: true }), exec: reading() }), reason("not-cached"));
});

/** Run one read in a fresh Node process (its own git-version probe and ssh-command lookup) whose environment
 *  plants every inherited source of git configuration and tracing: GIT_TRACE, a system configuration
 *  (GIT_CONFIG_SYSTEM, trace2.perfTarget) and a global one under HOME (~/.gitconfig, trace2.eventTarget). Each
 *  names a file git writes when it honours that source. → the trace files git wrote. */
function readInChild(c, mode) {
  const dir = scratch(), home = join(dir, "home");
  mkdirSync(home);
  const traces = { env: join(dir, "env-trace"), system: join(dir, "system-trace"), global: join(dir, "global-trace") };
  writeFileSync(join(dir, "system"), `[trace2]\n\tperfTarget = ${traces.system}\n`);
  writeFileSync(join(home, ".gitconfig"), `[trace2]\n\teventTarget = ${traces.global}\n`);
  const remote = fileURLToPath(new URL("../lib/remote.mjs", import.meta.url));
  const script = `const { createReadSession, observeRemote, readRemoteFile } = await import(${JSON.stringify(remote)});
const session = createReadSession(${JSON.stringify(mode)});
const opts = { cacheDir: ${JSON.stringify(c.cacheDir)}, session };
const obs = await observeRemote(${JSON.stringify(c.url)}, opts);
const file = await readRemoteFile(${JSON.stringify(c.url)}, obs.commit, "a.txt", opts);
session.close();
process.stdout.write(Buffer.from(file.bytes).toString("utf8"));`;
  const out = execFileSync(process.execPath, ["--input-type=module", "-e", script], {
    env: { PATH: process.env.PATH, HOME: home, GIT_TRACE: traces.env, GIT_CONFIG_SYSTEM: join(dir, "system") }, stdio: ["ignore", "pipe", "pipe"],
  }).toString("utf8");
  assert.equal(out, "one\n");
  return Object.entries(traces).filter(([, f]) => existsSync(f)).map(([k]) => k);
}

test("read-only: every git runs in the mode's own short environment, with no system or global configuration and no ssh-command lookup; the ordinary offline session honours all three inherited sources", async () => {
  const c = await cached();
  await unchanged(c.cacheDir, () => assert.deepEqual(readInChild(c, { offline: true, readOnly: true }), []));
  // The distinguishing negative: the ordinary session's git (and its core.sshCommand lookup) inherit them.
  assert.deepEqual(readInChild(c, { offline: true }).sort(), ["env", "global", "system"]);
});

/** The peel the offline read asks the cache (`rev-parse --verify -q <oid>^{commit}`), answered by this host's real
 *  git: 0 for a present commit, 1 for an object id that is absent or does not peel to a commit, 128 for a cache git
 *  refuses to open: a repository directory (GIT_DIR) that is no repository, and a working directory that is none.
 *  git's fatal "not a git repository" answers the same whatever the host's safe.directory configuration says. */
test("real git: the cache peel exits 0 for a present commit, 1 for an absent or non-commit object, 128 for a refused cache or no repository", async () => {
  const c = await cached();
  const peel = async (dir, oid, env = {}) => {
    try { await runGit(["--no-optional-locks", "-C", dir, "rev-parse", "--verify", "-q", `${oid}^{commit}`], { env: { ...process.env, ...env } }); return 0; }
    catch (error) { return error.code; }
  };
  const tree = git(c.entry, "rev-parse", `${c.commit}^{tree}`);
  assert.equal(await peel(c.entry, c.commit), 0);
  assert.equal(await peel(c.entry, "1".repeat(40)), 1);
  assert.equal(await peel(c.entry, tree), 1);
  assert.equal(await peel(c.entry, c.commit, { GIT_DIR: scratch() }), 128);
  assert.equal(await peel(scratch(), c.commit), 128);
});

/** A git runner whose cache peel fails as `failure` says; every other git call is the real one. */
const peelFails = (failure) => (args, opts) => (args.some((a) => a.endsWith("^{commit}")) ? failure(args, opts) : runGit(args, opts));
const exited = (code, stderr = "") => () => Promise.reject(Object.assign(new Error(`Command failed: git (exit ${code})`), { code, signal: null, killed: false, stdout: Buffer.alloc(0), stderr: Buffer.from(stderr), overflowed: false, timedOut: false }));
const gitFailed = (expected) => (e) => {
  assert.equal(e.code, "E_REMOTE_UNREADABLE");
  assert.equal(e.details.reason, "git-failed");
  assert.deepEqual({ status: e.details.status, signal: e.details.signal, start: e.details.start }, { status: null, signal: null, start: null, ...expected });
  return true;
};

test("offline, both sessions: a cache git fails to open is git-failed with its exit status, a missing commit stays not-cached, a held one reads", async () => {
  const c = await cached();
  for (const session of [readOnly, () => createReadSession({ offline: true })]) {
    const read = (oid, exec) => readRemoteFile(c.url, oid, "a.txt", { cacheDir: c.cacheDir, session: session(), ...(exec ? { exec } : {}) });
    assert.equal(text(await read(c.commit)), "one\n");
    await assert.rejects(read("1".repeat(40)), reason("not-cached"));
    // Real git refusing the cache: its repository directory is none, so git ends fatally with exit 128.
    const notARepository = (args, opts) => runGit(args, { ...opts, env: { ...(opts?.env ?? process.env), GIT_DIR: scratch() } });
    await assert.rejects(read(c.commit, peelFails(notARepository)), (e) => gitFailed({ status: 128 })(e) && /\(exit 128\)/.test(e.message) && /not a git repository/.test(e.message));
    // The reason comes from the exit status, never from git's words: text the stderr classifier reads as a missing
    // object is still git-failed.
    await assert.rejects(read(c.commit, peelFails(exited(128, "fatal: bad object 0000\n"))), gitFailed({ status: 128 }));
    await assert.rejects(read(c.commit, peelFails(exited(129, "error: unknown option\n"))), gitFailed({ status: 129 }));
  }
});

test("offline: a cache peel git ended by a signal, or git that could not start, is git-failed naming which; a peel the clock ended keeps its timeout", async () => {
  const c = await cached();
  const read = (exec) => readRemoteFile(c.url, c.commit, "a.txt", { cacheDir: c.cacheDir, session: readOnly(), exec });
  const killed = () => Promise.reject(Object.assign(new Error("Command failed: git"), { code: null, signal: "SIGKILL", killed: false, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), overflowed: false, timedOut: false }));
  const notStarted = () => Promise.reject(Object.assign(new Error("spawn git ENOENT"), { code: "ENOENT", errno: -2, syscall: "spawn git", stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), overflowed: false, timedOut: false }));
  const clocked = () => Promise.reject(Object.assign(new Error("Command failed: git (timed out after 1 ms)"), { code: null, killed: true, signal: "SIGTERM", timedOut: true, overflowed: false, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) }));
  await assert.rejects(read(peelFails(killed)), gitFailed({ signal: "SIGKILL" }));
  await assert.rejects(read(peelFails(notStarted)), gitFailed({ start: "ENOENT" }));
  await assert.rejects(read(peelFails(clocked)), reason("timeout"));
});

/** A git runner whose version probe (`git --version`) fails as `failure` says; every other git call is the real one.
 *  The probe is kept per runner, so each runner's probe is its own. */
const versionFails = (failure) => (args, opts) => (args.includes("--version") ? failure(args, opts) : runGit(args, opts));

test("offline: the version probe the cache read runs first fails as the peel does: git-failed naming the exit status, signal or start; its timeout stays timeout; its cancellation is cancelled", async () => {
  const c = await cached();
  const read = (exec, session = readOnly()) => readRemoteFile(c.url, c.commit, "a.txt", { cacheDir: c.cacheDir, session, exec });
  const notStarted = () => Promise.reject(Object.assign(new Error("spawn git ENOENT"), { code: "ENOENT", errno: -2, syscall: "spawn git", stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), overflowed: false, timedOut: false }));
  const killed = () => Promise.reject(Object.assign(new Error("Command failed: git"), { code: null, signal: "SIGKILL", killed: false, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), overflowed: false, timedOut: false }));
  const clocked = () => Promise.reject(Object.assign(new Error("Command failed: git (timed out after 1 ms)"), { code: null, killed: true, signal: "SIGTERM", timedOut: true, overflowed: false, stdout: Buffer.alloc(0), stderr: Buffer.alloc(0) }));
  for (const session of [readOnly, () => createReadSession({ offline: true })]) {
    await assert.rejects(read(versionFails(notStarted), session()), (e) => gitFailed({ start: "ENOENT" })(e) && /could not start: ENOENT/.test(e.message));
    await assert.rejects(read(versionFails(killed), session()), gitFailed({ signal: "SIGKILL" }));
    await assert.rejects(read(versionFails(exited(128, "fatal: odd\n")), session()), gitFailed({ status: 128 }));
    // Exit 1 is the peel's quiet "no such commit" only; a version probe ending with 1 is git-failed with status 1.
    await assert.rejects(read(versionFails(exited(1)), session()), gitFailed({ status: 1 }));
    // A probe git answers with output that is no git version: no exit status, signal or start to name, so all null.
    const unparsable = () => Promise.resolve({ stdout: Buffer.from("not a version\n"), stderr: Buffer.alloc(0) });
    await assert.rejects(read(versionFails(unparsable), session()), gitFailed({}));
    await assert.rejects(read(versionFails(clocked), session()), reason("timeout"));
  }
  // A probe the command cancelled (real runGit under an already-aborted signal): nothing was answered, as for a
  // cancelled peel.
  const cancelled = (args, opts) => { const ac = new AbortController(); ac.abort(); return runGit(args, { ...opts, signal: ac.signal }); };
  await assert.rejects(read(versionFails(cancelled)), (e) => reason("unknown")(e) && e.details.cancelled === true);
});

test("a fresh process with no git on PATH: the offline read's first git is its version probe, and the read answers git-failed with start ENOENT, writing nothing", async () => {
  const c = await cached();
  const emptyBin = join(scratch(), "bin");
  mkdirSync(emptyBin);
  // A fresh process, because the version probe is kept per runner for the process: here it is the first git run.
  const module = fileURLToPath(new URL("../lib/remote.mjs", import.meta.url));
  const driver = `import { createReadSession, readRemoteFile } from ${JSON.stringify(module)};
for (const session of [createReadSession({ offline: true, readOnly: true }), createReadSession({ offline: true })]) {
  try { await readRemoteFile(${JSON.stringify(c.url)}, ${JSON.stringify(c.commit)}, "a.txt", { cacheDir: ${JSON.stringify(c.cacheDir)}, session }); console.log(JSON.stringify({ read: true })); }
  catch (e) { console.log(JSON.stringify({ code: e.code, reason: e.details?.reason, status: e.details?.status, signal: e.details?.signal, start: e.details?.start })); }
  finally { await session.close(); }
}`;
  const before = snapshot(c.cacheDir);
  const child = spawnSync(process.execPath, ["--input-type=module", "-e", driver], { cwd: "/", env: { PATH: emptyBin, HOME: scratch(), NODE_DISABLE_COMPILE_CACHE: "1" }, encoding: "utf8" });
  assert.equal(child.status, 0, child.stderr);
  assert.equal(child.stderr, "");
  const answer = { code: "E_REMOTE_UNREADABLE", reason: "git-failed", status: null, signal: null, start: "ENOENT" };
  assert.deepEqual(child.stdout.trim().split("\n").map((line) => JSON.parse(line)), [answer, answer]);
  assert.deepEqual(snapshot(c.cacheDir), before);
});

test("online: a version probe that fails is the remote read's unreadable, unchanged", async () => {
  const c = await cached();
  renameSync(`${c.url}-gone`, c.url);
  const notStarted = () => Promise.reject(Object.assign(new Error("spawn git ENOENT"), { code: "ENOENT", errno: -2, syscall: "spawn git", stdout: Buffer.alloc(0), stderr: Buffer.alloc(0), overflowed: false, timedOut: false }));
  await assert.rejects(readRemoteFile(c.url, c.commit, "a.txt", { cacheDir: c.cacheDir, session: createReadSession(), exec: versionFails(notStarted) }), reason("unknown"));
});

test("online: a cache peel git fails is still healed by the fetch, as before", async () => {
  const c = await cached();
  renameSync(`${c.url}-gone`, c.url);
  let failed = 0;
  const once = (args, opts) => (failed++ === 0 ? exited(128, "fatal: detected dubious ownership\n")() : runGit(args, opts));
  const file = await readRemoteFile(c.url, c.commit, "a.txt", { cacheDir: c.cacheDir, session: createReadSession(), exec: peelFails(once) });
  assert.equal(text(file), "one\n");
  assert.equal(failed > 1, true);
});

test("offline, both sessions: a cache peel the command cancelled is cancelled, not not-cached and not a failed start; git output over its budget is git-failed saying so", async () => {
  const c = await cached();
  // Real runGit under an already-aborted signal: the command gave the read up, git answered nothing.
  const cancelled = (args, opts) => { const ac = new AbortController(); ac.abort(); return runGit(args, { ...opts, signal: ac.signal }); };
  // Real runGit with a one-byte output budget: the kernel's own cleanup ends git, which is no terminal signal of git's.
  const overBudget = (args, opts) => runGit(args, { ...opts, maxBuffer: 1 });
  for (const session of [readOnly, () => createReadSession({ offline: true })]) {
    const read = (exec) => readRemoteFile(c.url, c.commit, "a.txt", { cacheDir: c.cacheDir, session: session(), exec });
    await assert.rejects(read(peelFails(cancelled)), (e) => {
      assert.equal(e.code, "E_REMOTE_UNREADABLE");
      assert.equal(e.details.reason, "unknown");
      assert.equal(e.details.cancelled, true);
      assert.equal(e.details.start, undefined);
      return true;
    });
    await assert.rejects(read(peelFails(overBudget)), (e) => gitFailed({})(e) && /output exceeded its budget/.test(e.message) && !/signal/.test(e.message));
  }
});

test("online: a cache peel the command cancelled is still not held, and the fetch reads it, as before", async () => {
  const c = await cached();
  renameSync(`${c.url}-gone`, c.url);
  let first = true;
  const cancelledOnce = (args, opts) => { if (!first) return runGit(args, opts); first = false; const ac = new AbortController(); ac.abort(); return runGit(args, { ...opts, signal: ac.signal }); };
  assert.equal(text(await readRemoteFile(c.url, c.commit, "a.txt", { cacheDir: c.cacheDir, session: createReadSession(), exec: peelFails(cancelledOnce) })), "one\n");
});

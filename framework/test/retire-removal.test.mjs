import "../scripts/test-file-tmpdir.mjs";
// The removal of a retired home (lib/retire-removal.mjs). A folder without its owner's write
// permission cannot be emptied, and a removal that met one stopped half-way, after the retire hooks:
// what they had undone could not be undone again, and no retire ended what was left. So a retire
// opens such a folder itself, right before it removes it; it refuses one that it cannot open before
// it stops or runs anything; and when a removal fails all the same, the next retire knows which
// hooks are done.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { claimHomeFor, releaseHomeClaim } from "../lib/core.mjs";
import { foldersThatStay, openFolders, readRemovalRecord, removalRecordPath, removeHome, writeRemovalRecord } from "../lib/retire-removal.mjs";
import { sessionEndOf } from "../lib/session-end.mjs";
import { runFaulted } from "./helpers/fs-gate-preload.mjs";
import { CLI, cli, fixture, fixtureGit, hookCapability, readJson, recoveryRootOf, spawn, write } from "./helpers/retire-work-safety-fixture.mjs";

const ROOT = process.getuid?.() === 0;
const SKIP_FOR_ROOT = "root writes into a folder whatever its mode, so the case cannot be built";
const mode = (path) => lstatSync(path).mode & 0o7777;
/** A retire hook that says it ran, beside the home, and is done unless `incomplete-<name>` is there. */
const HOOK = `import { appendFileSync, existsSync } from "node:fs";
import { basename, dirname, join } from "node:path";
const home = process.env.OATS_INSTANCE_HOME, beside = (what) => join(dirname(home), what + "-" + basename(home));
appendFileSync(beside("ran"), "ran\\n");
console.log(JSON.stringify({ meta: existsSync(beside("incomplete")) ? { retired: false, reason: "asked to" } : { retired: true } }));
`;
const beside = (home, what) => join(dirname(home), `${what}-${basename(home)}`);
const hookRuns = (home) => (existsSync(beside(home, "ran")) ? readFileSync(beside(home, "ran"), "utf8").split("\n").filter(Boolean).length : 0);
const retired = (f, spawned, ...flags) => cli(f, ["retire", basename(spawned.home), "--json", ...flags]);
const refusal = (r) => { assert.equal(r.status, 1, r.stdout + r.stderr); return JSON.parse(r.stdout).error; };
/** A folder of mode 555 with a file in it, `parts` under `root`, as a Go module cache has. */
function closedFolder(root, ...parts) {
  const dir = join(root, ...parts);
  write(join(dir, "mod.txt"), "module bytes\n", 0o444);
  chmodSync(dir, 0o555);
  return dir;
}
/** Run `body` with a fixture, and then open every folder under it (a recovery keeps the modes), so that
 *  the fixture can be removed. */
function withFixture(options, body) {
  const f = fixture(options);
  try { return body(f); } finally { openFolders([{ path: f.base }]); }
}
/** The retire of `spawned` with one node:fs call of it that fails. */
const faulted = (f, spawned, gate, ...flags) => {
  const gateDir = join(f.base, `gates-${f.runs = (f.runs ?? 0) + 1}`);
  return runFaulted([CLI, "retire", basename(spawned.home), "--json", ...flags, "--dir", f.dep], { cwd: f.dep, env: f.env, gateDir, gates: [{ name: "fault", every: true, ...gate }] });
};

test("a home with folders of mode 555 is retired: they are opened for the removal, and nothing outside the home is", (t) => {
  if (ROOT) { t.skip(SKIP_FOR_ROOT); return; }
  withFixture({ capabilities: hookCapability(HOOK) }, (f) => {
    const s = spawn(f, "readonly");
    const outer = closedFolder(s.home, "proof", "out", "a", "inner");
    closedFolder(s.home, "proof", "out", "a");
    // A link in the home to a folder that is not the home's: neither it nor what it leads to is touched.
    const elsewhere = closedFolder(f.base, "elsewhere", "cache");
    symlinkSync(elsewhere, join(s.home, "proof", "link"));
    assert.equal(mode(outer), 0o555, "fixture premise");
    const r = retired(f, s);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.deepEqual([existsSync(s.home), hookRuns(s.home)], [false, 1]);
    assert.deepEqual([mode(elsewhere), readFileSync(join(elsewhere, "mod.txt"), "utf8")], [0o555, "module bytes\n"]);
    // The recovery holds the folder as it was, its mode and its file's too.
    const [copy] = readdirSync(recoveryRootOf(s.home));
    const kept = join(recoveryRootOf(s.home), copy, "home", "proof", "out", "a");
    assert.deepEqual([mode(kept), mode(join(kept, "mod.txt"))], [0o555, 0o444]);
    assert.equal(existsSync(removalRecordPath(s.home)), false, "nothing is left beside the home");
  });
});

test("a retire that does not remove the home leaves its folders as they are", (t) => {
  if (ROOT) { t.skip(SKIP_FOR_ROOT); return; }
  withFixture({ capabilities: hookCapability(HOOK) }, (f) => {
    const s = spawn(f, "refused");
    const dir = closedFolder(s.home, "proof");
    writeFileSync(beside(s.home, "incomplete"), "");
    const r = retired(f, s);
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.deepEqual([existsSync(join(dir, "mod.txt")), mode(dir), mode(join(dir, "mod.txt"))], [true, 0o555, 0o444]);
  });
});

test("--discard-worktree removes a work tree that holds folders of mode 555", (t) => {
  if (ROOT) { t.skip(SKIP_FOR_ROOT); return; }
  withFixture({}, (f) => {
    const s = spawn(f, "discard");
    closedFolder(join(s.home, "work"), "cache", "modules");
    const r = retired(f, s, "--discard-worktree");
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.equal(existsSync(s.home), false);
  });
});

test("a work tree that is kept is moved with its folders as they are", (t) => {
  if (ROOT) { t.skip(SKIP_FOR_ROOT); return; }
  withFixture({}, (f) => {
    const s = spawn(f, "kept");
    closedFolder(join(s.home, "work"), "cache", "modules");
    const r = retired(f, s);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    const moved = join(JSON.parse(r.stdout).retention.movedTo, "cache", "modules");
    assert.deepEqual([existsSync(s.home), mode(moved)], [false, 0o555]);
  });
});

test("a folder that the system refuses to change refuses the retire before anything is stopped, run or removed, and names it; --force too", (t) => {
  if (ROOT) { t.skip(SKIP_FOR_ROOT); return; }
  withFixture({ capabilities: hookCapability(HOOK) }, (f) => {
    const s = spawn(f, "immutable");
    const dir = join(s.home, "proof");
    write(join(dir, "f"), "x\n");
    for (const flags of [[], ["--force"]]) {
      // A folder marked immutable, or one of a read-only file system, answers so to its owner.
      const error = refusal(faulted(f, s, { fn: "accessSync", path: dir, throws: "EPERM" }, ...flags));
      assert.equal(error.code, "E_WORK_PRESERVATION_FAILED");
      assert.ok(error.message.includes(`the folder ${dir} cannot be emptied: the system refuses a write into it (EPERM). Make it writable, then retire again. Nothing was stopped, run or removed.`), error.message);
      assert.deepEqual([error.details.reached.phase, error.details.reached.hooksStarted, error.details.reached.home], ["before-effects", false, "kept"]);
    }
    // The folder that holds the homes: the home itself could not be taken out of it.
    const closed = refusal(faulted(f, s, { fn: "accessSync", path: dirname(s.home), throws: "EACCES" }));
    assert.ok(closed.message.includes(`refuses a write into ${dirname(s.home)} (EACCES)`), closed.message);
    assert.deepEqual([hookRuns(s.home), existsSync(join(s.home, "instance.json")), existsSync(recoveryRootOf(s.home))], [0, true, false]);
    // --keep-dir removes no home, so none of this is in its way.
    assert.equal(faulted(f, s, { fn: "accessSync", path: dir, throws: "EPERM" }, "--keep-dir").status, 0);
  });
});

test("a folder of another user's: it is named with its owner, and never opened", (t) => {
  if (ROOT) { t.skip(SKIP_FOR_ROOT); return; }
  withFixture({}, (f) => {
    const dir = closedFolder(f.base, "home", "theirs");
    const tree = [{ path: join(f.base, "home") }];
    assert.deepEqual(foldersThatStay(tree), [], "this user's own can be opened");
    const own = process.geteuid;
    try {
      process.geteuid = () => own.call(process) + 1;
      assert.deepEqual(foldersThatStay(tree), [{ path: dir, uid: own.call(process) }]);
      openFolders(tree);
      assert.equal(mode(dir), 0o555);
      assert.deepEqual(foldersThatStay([{ path: join(f.base, "home"), without: [dir] }]), []);
    } finally { process.geteuid = own; }
    openFolders([{ path: join(f.base, "home"), rootOnly: true }]);
    assert.equal(mode(dir), 0o555, "a tree's own folder alone");
    openFolders(tree);
    assert.equal(mode(dir), 0o755);
  });
});

test("a removal that fails after the hooks: the next retire knows the home, does not run the finished hooks again, and ends it", () => {
  withFixture({ capabilities: hookCapability(HOOK) }, (f) => {
    const s = spawn(f, "half");
    write(join(s.home, "notes", "n.md"), "a note\n");
    write(join(s.home, ".oats-stop.json"), "{}\n");
    const error = refusal(faulted(f, s, { fn: "rmSync", path: join(s.home, "notes"), throws: "EBUSY" }));
    assert.deepEqual([error.code, error.details.reached.phase, error.details.reached.home], ["E_LIFECYCLE_FAILED", "removal", "partial"]);
    assert.deepEqual([".oats", "instance.json", ".oats-stop.json"].filter((name) => !existsSync(join(s.home, name))), [], "what says which home it is, and that it was stopped, goes last");
    const created = readJson(join(s.home, "instance.json")).createdAt;
    assert.deepEqual(readRemovalRecord(s.home), { action: "retire", retireHooks: [{ capability: "acme.hook", meta: { retired: true } }], retireHooksFor: created });
    // What the hook reads is gone: run again, it could only fail.
    assert.equal(hookRuns(s.home), 1);
    const again = retired(f, s);
    assert.equal(again.status, 0, again.stdout + again.stderr);
    assert.deepEqual([hookRuns(s.home), existsSync(s.home), existsSync(removalRecordPath(s.home))], [1, false, false]);
  });
});

test("a removal that stops half-way leaves what says how the session ended: a stopped home does not read as lost", { skip: ROOT && SKIP_FOR_ROOT }, () => {
  withFixture({}, (f) => {
    const startId = "start-1", marks = { stopped: [".oats-stop.json", { startId }], exited: [".oats-start-exited", { startId, status: 0 }] };
    for (const [end, [mark, said]] of Object.entries(marks)) {
      const home = join(f.base, `half-${end}`);
      write(join(home, "instance.json"), JSON.stringify({ startId }));
      write(join(home, mark), JSON.stringify(said));
      write(join(home, "AGENTS.md"), "briefing\n");
      write(join(home, ".oats-attachments", "a.txt"), "attached\n");
      write(join(home, "work", "file"), "work\n");
      closedFolder(home, ".oats", "modules");
      const endOf = () => sessionEndOf(home, readJson(join(home, "instance.json")));
      assert.equal(endOf(), end, "fixture premise");
      // The folder that cannot be emptied (EACCES), or on macOS the one above it, which is then not empty (ENOTEMPTY).
      assert.throws(() => removeHome(home), { code: /^(EACCES|ENOTEMPTY)$/ });
      assert.deepEqual([readdirSync(home).sort(), readdirSync(join(home, "work")), endOf()], [[".oats", mark, "instance.json", "work"], [], end]);
      openFolders([{ path: home }]);
      removeHome(home);
      assert.equal(existsSync(home), false);
    }
  });
});

test("a hook that had not finished is run again after a removal that failed, and so is one of another home of that name or of a home that was taken since", () => {
  withFixture({ capabilities: hookCapability(HOOK) }, (f) => {
    // Forced past a cleanup that is not done: the record does not say that it is.
    const owes = spawn(f, "owes");
    writeFileSync(beside(owes.home, "incomplete"), "");
    refusal(faulted(f, owes, { fn: "rmSync", path: join(owes.home, "AGENTS.md"), throws: "EBUSY" }, "--force"));
    assert.deepEqual(readRemovalRecord(owes.home).retireHooks, []);
    assert.equal(retired(f, owes).status, 1);
    assert.equal(hookRuns(owes.home), 2);

    const done = [{ capability: "acme.hook", meta: { retired: true } }];
    const other = spawn(f, "other");
    writeRemovalRecord(other.home, done, "2020-01-01T00:00:00.000Z");
    assert.equal(retired(f, other).status, 0);
    assert.equal(hookRuns(other.home), 1, "the record was of an earlier home");

    const taken = spawn(f, "taken");
    writeRemovalRecord(taken.home, done, readJson(join(taken.home, "instance.json")).createdAt);
    releaseHomeClaim(claimHomeFor("stop", basename(taken.home), taken.home));
    assert.notEqual(readRemovalRecord(taken.home), null, "a stop makes nothing that a hook undoes");
    releaseHomeClaim(claimHomeFor("start", basename(taken.home), taken.home));
    assert.equal(readRemovalRecord(taken.home), null);
    assert.equal(retired(f, taken).status, 0);
    assert.equal(hookRuns(taken.home), 1);
  });
});

test("the installed pair's own messaging hook ends a home whose own copy did not finish, on the second retire and not on the first", () => {
  const messaging = { "aweb.messaging": { manifest: { description: "messaging of an earlier version", hooks: { retire: "retire.mjs" } }, files: { "retire.mjs": HOOK } } };
  withFixture({ capabilities: messaging }, (f) => {
    const s = spawn(f, "old");
    writeFileSync(beside(s.home, "incomplete"), "");
    // The kernel as the pair's launcher makes it (lib/framework-pair.mjs), in a process of its own: it stays so.
    const url = (path) => JSON.stringify(new URL(path, import.meta.url).href);
    const pair = () => spawnSync(process.execPath, ["--input-type=module", "-e", `import { enterFrameworkPair } from ${url("../lib/framework-pair.mjs")};
enterFrameworkPair();
const { retireInstance } = await import(${url("../lib/core.mjs")});
console.log(JSON.stringify(retireInstance(${JSON.stringify(f.root)}, ${JSON.stringify(basename(s.home))})));`], { cwd: f.dep, env: f.env, encoding: "utf8" });
    const first = pair();
    assert.equal(first.status, 0, first.stdout + first.stderr);
    assert.deepEqual([JSON.parse(first.stdout).capabilityMeta, hookRuns(s.home), existsSync(s.home)], [{ "aweb.messaging": { retired: false, reason: "asked to" } }, 1, true]);
    const second = pair();
    assert.equal(second.status, 0, second.stdout + second.stderr);
    assert.deepEqual([hookRuns(s.home), existsSync(s.home)], [1, false], "the home's copy was not run again");
  });
});

test("an agent whose branch was deleted once its work was merged is retired: at the remote alone, and here too with its work tree", () => {
  for (const flags of [[], ["--discard-worktree"]]) {
    for (const here of [false, true]) {
      withFixture({}, (f) => {
        const s = spawn(f, "merged"), work = join(s.home, "work"), what = JSON.stringify({ flags, here });
        const git = (repo, ...args) => fixtureGit(repo, args, { encoding: "utf8" }).trim();
        const branch = git(work, "symbolic-ref", "--short", "HEAD"), ref = `refs/heads/${branch}`, remote = join(f.base, "remote.git");
        write(join(work, "mine.txt"), "committed\n");
        git(work, "add", "mine.txt");
        git(work, "commit", "-qm", "mine");
        git(null, "init", "-q", "--bare", remote);
        git(f.repo, "remote", "add", "elsewhere", remote);
        git(f.repo, "push", "-q", "elsewhere", branch);
        git(remote, "update-ref", "-d", ref);
        git(f.repo, "fetch", "-q", "--prune", "elsewhere");
        if (here) { git(f.repo, "worktree", "remove", "--force", work); git(f.repo, "branch", "-qD", branch); }
        // The home has something of its own to keep: that is what a recovery is made for.
        write(join(s.home, "notes.md"), "a note\n");
        const r = retired(f, s, ...flags);
        assert.equal(r.status, 0, what + r.stdout + r.stderr);
        const answer = JSON.parse(r.stdout);
        assert.equal(existsSync(s.home), false, what);
        assert.equal(readFileSync(join(answer.workRecovery.path, "home", "notes.md"), "utf8"), "a note\n", what);
        assert.equal(answer.retention.worktree, flags.length ? "removed" : here ? "absent" : "retained", what);
        // No branch is made again, and none is deleted.
        assert.equal(git(f.repo, "for-each-ref", "--format=%(refname)", ref), here ? "" : ref, what);
      });
    }
  }
});

import "../scripts/test-file-tmpdir.mjs";
// A retire whose hook reports incomplete cleanup leaves the worktree exactly as it was (awebai/oats#444): the
// home is quarantined before any worktree step, so the retry can still reach the hook and the work it needs.
// The retry does the worktree step only once nothing else is outstanding (retain by default, remove with
// --discard-worktree), and a work directory whose git admin entry is gone is reported, never removed: --force
// refuses it before any hook runs.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { accessSync, constants, existsSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, isAbsolute, join } from "node:path";
import { FAILED_SPAWN_BRANCH_LEFT, listInstances, retireInstance } from "../lib/core.mjs";
import { v2Deployment } from "./helpers/v2-deployment.mjs";

/** A deployment whose retire hook reports incomplete cleanup while `<flags>/stubborn` exists, and records each
 *  run in `<flags>/ran`. */
async function stubbornInstance(t, name) {
  const flags = mkdtempSync(join(tmpdir(), "oats-retire-flags-")); t.after(() => rmSync(flags, { recursive: true, force: true }));
  const hook = `import { appendFileSync, existsSync } from "node:fs";
appendFileSync(${JSON.stringify(join(flags, "ran"))}, "ran\\n");
console.log(JSON.stringify({ meta: existsSync(${JSON.stringify(join(flags, "stubborn"))}) ? { retired: false, reason: "capture-unfinished" } : { retired: true } }));
`;
  const fx = v2Deployment({ souls: { dev: { soul: { work: "worktree", capabilities: { "test.stubborn": { from: "here" } } } } },
    capabilities: { "test.stubborn": { manifest: { hooks: { retire: "hook.mjs" } }, files: { "hook.mjs": hook } } } });
  t.after(fx.cleanup);
  const hostPath = process.env.PATH; process.env.PATH = fx.env.PATH; t.after(() => { process.env.PATH = hostPath; });
  const r = await fx.spawn("dev", { instance: name, work: "worktree" });
  const meta = JSON.parse(readFileSync(join(r.home, "instance.json"), "utf8"));
  const work = join(r.home, "work");
  const git = (...args) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", ...args], { encoding: "utf8" }).trim();
  writeFileSync(join(work, "unpushed.txt"), "work nobody else has\n");
  git("-C", work, "add", "unpushed.txt"); git("-C", work, "commit", "-qm", "unpushed work");
  const tip = git("-C", work, "rev-parse", "HEAD");
  writeFileSync(join(flags, "stubborn"), "");
  return {
    fx, home: r.home, work, meta, tip, git,
    settle: () => rmSync(join(flags, "stubborn")),
    runs: () => (existsSync(join(flags, "ran")) ? readFileSync(join(flags, "ran"), "utf8").split("\n").filter(Boolean).length : 0),
    registered: () => git("-C", meta.repo, "worktree", "list", "--porcelain").split("\n").filter((l) => l.startsWith("worktree ")).map((l) => l.slice("worktree ".length)),
    branchTip: () => { try { return git("-C", meta.repo, "rev-parse", "--verify", "--quiet", `refs/heads/${meta.branch}`); } catch { return null; } },
    retire: (o = {}) => fx.inEnv(() => retireInstance(fx.root, name, { tmuxSession: "oats-test-nosuch", ...o })),
  };
}

for (const [flags, label] of [[{}, "plain"], [{ discardWorktree: true }, "--discard-worktree"]]) {
  test(`(a) ${label}: a hook reporting incomplete cleanup quarantines the home before any worktree step`, async (t) => {
    const w = await stubbornInstance(t, label === "plain" ? "dev-plain" : "dev-discard");
    const r = await w.retire(flags);
    assert.ok(r.rollbackIncomplete?.length, "the home is quarantined");
    // The worktree step did not run: no retention record, and the incomplete list says why.
    assert.equal(r.retention, null);
    assert.equal(r.worktreeRemoved, false);
    assert.ok(r.rollbackIncomplete.some((m) => m.startsWith(`git worktree ${w.work}: kept for the retry; outstanding: `)), JSON.stringify(r.rollbackIncomplete));
    assert.equal(existsSync(join(w.work, "unpushed.txt")), true, "the worktree is where it was");
    assert.ok(w.registered().includes(w.work), "its admin entry is untouched");
    assert.equal(w.git("-C", w.work, "rev-parse", "HEAD"), w.tip);
    assert.equal(w.branchTip(), w.tip, "the branch is untouched");
  });
}

test("(b) a retry that is still incomplete keeps the worktree for the next retry; the hook runs every time", async (t) => {
  const w = await stubbornInstance(t, "dev-again");
  await w.retire({ discardWorktree: true });
  const r = await w.retire({ discardWorktree: true });
  assert.ok(r.rollbackIncomplete?.length);
  assert.equal(r.retention, null);
  assert.equal(r.worktreeRemoved, false);
  assert.equal(w.runs(), 2, "the retry reached the hook");
  assert.ok(w.registered().includes(w.work));
  assert.equal(w.branchTip(), w.tip);
});

test("(b) once nothing is outstanding, the retry retains the worktree by default", async (t) => {
  const w = await stubbornInstance(t, "dev-retain");
  await w.retire();
  w.settle();
  const r = await w.retire();
  assert.equal(r.rollbackIncomplete, undefined, JSON.stringify(r.rollbackIncomplete));
  assert.equal(existsSync(w.home), false, "the home is retired");
  assert.equal(r.retention.worktree, "retained");
  assert.equal(r.worktreeRemoved, false);
  assert.equal(w.git("-C", r.retention.movedTo, "rev-parse", "HEAD"), w.tip, "the retained worktree has the work");
  assert.ok(w.registered().includes(r.retention.movedTo));
  assert.equal(w.branchTip(), w.tip);
});

test("(b) once nothing is outstanding, the retry removes the worktree with --discard-worktree, and keeps the branch", async (t) => {
  const w = await stubbornInstance(t, "dev-remove");
  await w.retire({ discardWorktree: true });
  w.settle();
  const r = await w.retire({ discardWorktree: true });
  assert.equal(r.rollbackIncomplete, undefined, JSON.stringify(r.rollbackIncomplete));
  assert.equal(existsSync(w.home), false);
  assert.equal(r.retention.worktree, "removed");
  assert.equal(r.worktreeRemoved, true);
  assert.ok(!w.registered().includes(w.work));
  assert.equal(w.branchTip(), w.tip, "no retire deletes a branch");
});

test("(b) a removal that fails in the retry refuses and is not attempted again: a HEAD that moved meanwhile keeps its worktree and the home", async (t) => {
  const w = await stubbornInstance(t, "dev-moved");
  await w.retire({ discardWorktree: true });
  w.settle();
  // A stand-in `git` first on PATH passes every call to the real Git, except the first request to remove a
  // worktree: then it detaches the worktree's HEAD, commits, and fails without removing anything. Every later
  // removal would go through, so a second attempt after the check of HEAD would remove the new commit's worktree.
  const real = (process.env.PATH || "").split(delimiter).filter(isAbsolute).map((d) => join(d, "git"))
    .find((c) => { try { accessSync(c, constants.X_OK); return true; } catch { return false; } });
  assert.ok(real, "this test needs git on PATH");
  const bin = mkdtempSync(join(tmpdir(), "oats-git-stand-in-")); t.after(() => rmSync(bin, { recursive: true, force: true }));
  const marker = join(bin, "moved");
  const q = (s) => `'${s.replace(/'/g, `'\\''`)}'`;
  writeFileSync(join(bin, "git"), `#!/bin/sh
case " $* " in *" worktree remove "*)
  if [ ! -e ${q(marker)} ]; then
    ${q(real)} -C ${q(w.work)} checkout --quiet --detach &&
    ${q(real)} -C ${q(w.work)} -c user.name=t -c user.email=t@t -c commit.gpgSign=false commit --quiet --allow-empty -m 'made while the removal failed' &&
    ${q(real)} -C ${q(w.work)} rev-parse HEAD > ${q(marker)}
    exit 1
  fi ;;
esac
exec ${q(real)} "$@"
`, { mode: 0o755 });
  process.env.PATH = `${bin}${delimiter}${process.env.PATH}`; // stubbornInstance restores the host's PATH

  // The removal is verified (awebai/oats#679): one that did not happen is a refusal, never a removed worktree.
  await assert.rejects(w.retire({ discardWorktree: true }), (e) => e.code === "E_WORK_PRESERVATION_FAILED"
    && e.message.includes(`the worktree at ${w.work} could not be removed, or its removal could not be verified`)
    && e.message.includes("The retire hooks have run; the home is kept"));
  assert.equal(existsSync(marker), true, "fixture premise: the retry asked Git to remove the worktree, and HEAD moved");
  const moved = readFileSync(marker, "utf8").trim();
  assert.notEqual(moved, w.tip, "fixture premise: HEAD is at another commit than the one that was inspected");
  assert.equal(w.git("-C", w.work, "rev-parse", "HEAD"), moved, "the worktree is kept, at the commit HEAD moved to");
  assert.ok(w.registered().includes(realpathSync(w.work)), "and is still registered");
  assert.equal(existsSync(join(w.home, "instance.json")), true, "the home is kept for the next retry");
  assert.equal(existsSync(join(w.home, ".oats-rollback-incomplete.json")), true, "and so is its quarantine");
});

test("a retry of a quarantine that owes its branch stays incomplete while the branch exists or cannot be shown gone, with a fixed item that names no branch; it completes once Git has deleted the branch", async (t) => {
  const w = await stubbornInstance(t, "dev-owes");
  await w.retire({ discardWorktree: true });
  w.settle();
  // A quarantine that owes the deletion of its recorded branch, as a failed spawn's rollback leaves it.
  const markerPath = join(w.home, ".oats-rollback-incomplete.json");
  const marker = JSON.parse(readFileSync(markerPath, "utf8"));
  marker.cleanup.outstanding = { ...marker.cleanup.outstanding, git: ["branch"] };
  writeFileSync(markerPath, JSON.stringify(marker, null, 2));
  assert.ok(w.meta.branch, "fixture premise: the instance records its branch");

  // The branch exists: the fixed item, without the branch's name; the receipt names the branch.
  const first = await w.retire({ discardWorktree: true });
  assert.deepEqual(first.rollbackIncomplete, [FAILED_SPAWN_BRANCH_LEFT]);
  assert.equal(first.rollbackIncomplete[0].includes(w.meta.branch), false, "the item holds no branch name");
  assert.equal(first.retention.worktree, "removed", "the worktree step ran");
  assert.equal(first.retention.recordedBranch, w.meta.branch, "and the receipt has the branch's name");
  assert.equal(first.branchDeleted, false);
  assert.equal(w.branchTip(), w.tip, "the branch is left");
  assert.equal(existsSync(join(w.home, "instance.json")), true, "the home is kept for the next retry");

  // The branch's ref file is damaged: Git cannot show the branch gone, so the debt stays.
  const gitPath = w.git("-C", w.meta.repo, "rev-parse", "--git-path", `refs/heads/${w.meta.branch}`);
  const refFile = isAbsolute(gitPath) ? gitPath : join(w.meta.repo, gitPath);
  assert.equal(existsSync(refFile), true, "fixture premise: the branch is a loose ref file");
  const refBytes = readFileSync(refFile);
  writeFileSync(refFile, "not an object id\n");
  const damaged = await w.retire();
  assert.equal(damaged.rollbackIncomplete?.length, 1, JSON.stringify(damaged.rollbackIncomplete));
  assert.ok(damaged.rollbackIncomplete[0].startsWith(`git branch ${w.meta.branch}: could not verify whether it still exists (`), damaged.rollbackIncomplete[0]);
  assert.equal(existsSync(join(w.home, "instance.json")), true);
  writeFileSync(refFile, refBytes);
  assert.equal(w.branchTip(), w.tip, "fixture premise: the ref file is restored");

  // The operator deletes the branch with Git: the retry shows it gone and completes.
  w.git("-C", w.meta.repo, "branch", "-D", w.meta.branch);
  const done = await w.retire();
  assert.equal(done.rollbackIncomplete, undefined, JSON.stringify(done.rollbackIncomplete));
  assert.equal(done.branchDeleted, false, "the retire deleted nothing");
  assert.equal(existsSync(w.home), false, "the home is retired");
});

test("(c) a work directory whose admin entry is gone is an incomplete item: the hooks run, the directory stays", async (t) => {
  const w = await stubbornInstance(t, "dev-orphan");
  w.settle();
  const admin = w.git("-C", w.work, "rev-parse", "--absolute-git-dir");
  rmSync(admin, { recursive: true, force: true });
  const r = await w.retire();
  assert.equal(w.runs(), 1, "the hook ran");
  assert.ok((r.rollbackIncomplete || []).some((m) => m.includes(w.work) && /admin entry is missing/.test(m)), JSON.stringify(r.rollbackIncomplete));
  assert.equal(existsSync(join(w.work, "unpushed.txt")), true, "the directory is kept");
  const row = (await w.fx.inEnv(() => listInstances(w.fx.root, "oats-test-nosuch"))).flatMap((a) => a.instances).find((i) => i.instance === "dev-orphan");
  assert.ok(row?.rollbackIncomplete, "status shows the home as half-retired, not as an idle instance");
  const again = await w.retire();
  assert.equal(w.runs(), 2, "a retry reaches the hook again");
  assert.ok(again.rollbackIncomplete?.length);
  assert.equal(existsSync(join(w.work, "unpushed.txt")), true);
  // Once the operator moves the directory out, the retry completes.
  const moved = join(w.fx.base, "rescued-work");
  execFileSync("mv", [w.work, moved]);
  const done = await w.retire();
  assert.equal(done.rollbackIncomplete, undefined, JSON.stringify(done.rollbackIncomplete));
  assert.equal(existsSync(w.home), false);
  assert.equal(existsSync(join(moved, "unpushed.txt")), true);
});

test("(b) a quarantined worktree that is already gone is reported absent, never as kept", async (t) => {
  const w = await stubbornInstance(t, "dev-gone");
  await w.retire();
  w.git("-C", w.meta.repo, "worktree", "remove", "--force", w.work);
  const r = await w.retire();
  assert.ok(r.rollbackIncomplete?.length, "the hook is still outstanding");
  assert.ok(!r.rollbackIncomplete.some((m) => m.includes("kept for the retry")), JSON.stringify(r.rollbackIncomplete));
  assert.equal(r.retention?.worktree, "absent");
});

// awebai/oats#679: a removal is verified. Its one exception: nothing at work/ (lstat finds no entry) and a
// repository that cannot be read is recorded absent, never removed, and the quarantine keeps it unverified.
/** A quarantine whose retry removes the worktree (--discard-worktree), with work/ already gone, then `entry`
 *  put at work/, and the repository moved where meta.repo no longer finds it. */
async function goneWithUnreadableRepository(t, name, entry = () => {}) {
  const w = await stubbornInstance(t, name);
  await w.retire({ discardWorktree: true });
  w.settle();
  w.git("-C", w.meta.repo, "worktree", "remove", "--force", w.work);
  entry(w);
  renameSync(w.meta.repo, `${w.meta.repo}-moved`);
  return w;
}

test("(b) a removal owed where work/ is gone and the repository cannot be read is recorded absent, never removed; the retry stays incomplete until --force overrides it", async (t) => {
  const w = await goneWithUnreadableRepository(t, "dev-unreadable");
  const item = `git worktree ${join(realpathSync(w.home), "work")}: could not verify removal (`;
  const r = await w.retire({ discardWorktree: true });
  assert.equal(r.retention?.worktree, "absent");
  assert.ok(r.rollbackIncomplete?.some((m) => m.startsWith(item)), JSON.stringify(r.rollbackIncomplete));
  assert.equal(existsSync(join(w.home, "instance.json")), true, "the home is kept for the next retry");
  const forced = await w.retire({ discardWorktree: true, force: true });
  assert.equal(forced.retention?.worktree, "absent");
  assert.ok(forced.forcedIncomplete?.some((m) => m.startsWith(item)), JSON.stringify(forced.forcedIncomplete));
  assert.equal(existsSync(w.home), false, "--force removes the home, as the operator's override");
});

// Before awebai/oats#973 this test pinned that a dangling link here was an entry at work/ whose owed removal could not
// be verified, so the retry refused (E_WORK_PRESERVATION_FAILED, --force included); #973 changed that by decision: a
// link at work/ is never the instance's own tree, so no worktree step runs for it and nothing is owed or verified through it.
for (const [o, label] of [[{ discardWorktree: true }, "--discard-worktree"], [{ discardWorktree: true, force: true }, "--discard-worktree --force"]]) {
  test(`(b) ${label}: a dangling symbolic link at work/ is a link, not a worktree whose removal is owed: with the repository unreadable the retry completes, the link goes with the home, and the receipt says it led nowhere`, async (t) => {
    const w = await goneWithUnreadableRepository(t, "dev-dangling", (w) => symlinkSync(join(w.fx.base, "nowhere"), w.work));
    const r = await w.retire(o);
    assert.equal(r.rollbackIncomplete, undefined, JSON.stringify(r.rollbackIncomplete));
    assert.equal(r.forcedIncomplete, undefined, JSON.stringify(r.forcedIncomplete));
    // The line a reader could get wrong: --discard-worktree was passed, and no worktree was removed or found
    // absent. No worktree step ran, and the receipt says so as data.
    assert.equal(r.retention, null, "no worktree step: not { worktree: \"absent\" }, not removed, not retained");
    assert.notEqual(r.retention?.worktree, "absent");
    assert.equal(r.worktreeRemoved, false, "although --discard-worktree was passed");
    assert.equal(r.branchDeleted, false);
    assert.equal(r.removedDir, true);
    assert.deepEqual(r.warnings, [`${w.work} was a link though the record says work mode worktree: nothing was retained or removed as a work tree, and it led nowhere that could be read`]);
    assert.equal(existsSync(w.home), false, "the home is removed, and the link with it");
    assert.equal(existsSync(`${w.meta.repo}-moved`), true, "the repository is where the fixture left it");
  });
}

test("--force with an incomplete hook retains the worktree before the home goes: no admin entry is left dangling", async (t) => {
  const w = await stubbornInstance(t, "dev-forced");
  const r = await w.retire({ force: true });
  assert.equal(existsSync(w.home), false, "--force removes the home");
  assert.ok(r.forcedIncomplete?.length, "and reports what stays outstanding");
  assert.equal(r.retention.worktree, "retained");
  assert.equal(w.git("-C", r.retention.movedTo, "rev-parse", "HEAD"), w.tip);
  assert.ok(w.registered().includes(r.retention.movedTo));
  assert.ok(!w.registered().includes(w.work), "no entry points into the removed home");
  assert.equal(w.branchTip(), w.tip);
});

test("(c) --force refuses an orphaned work directory before any hook runs", async (t) => {
  const w = await stubbornInstance(t, "dev-orphan-force");
  rmSync(w.git("-C", w.work, "rev-parse", "--absolute-git-dir"), { recursive: true, force: true });
  const e = await w.retire({ force: true }).then(() => null, (x) => x);
  assert.equal(e?.code, "E_WORK_PRESERVATION_FAILED", String(e?.message));
  assert.ok(e.message.includes(w.work) && /move it out or delete it/.test(e.message), e.message);
  assert.equal(w.runs(), 0, "no hook ran");
  assert.equal(existsSync(join(w.work, "unpushed.txt")), true, "the directory is kept");
});

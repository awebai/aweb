import "../scripts/test-file-tmpdir.mjs";
// The spawn receipt (feature hook-receipt) and the kernel before it, at PREDECESSOR: the home a kernel
// with the receipt leaves is retired by that older kernel on the same host (T19, T20 of the receipt's
// accepted plan).
//
// What this pins is the older kernel, not the one in this checkout: it is taken from Git at
// PREDECESSOR and run as a child (the mechanism of test/sandbox-domains-older-kernel.test.mjs), so
// the test proves the same thing after later changes land. The older reader admits, by assertion and
// not by assumption, what the newer kernel adds to the marker: the `hookScope` member of
// `inProgress`, and a capability row's `spawnReceipt: true`. It reads `inProgress` by its named keys
// (`hookPgid`, `hookStart`), ends the recorded group before any retire hook, and hands the retire
// hook the receipt the marker holds.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync, spawn as spawnChild } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { v2Deployment } from "./helpers/v2-deployment.mjs";
import { waitUntil } from "./helpers/host-fixture.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
/** The kernel before the spawn receipt: aweb 39d5a739, the framework this repository imported and
 *  cleaned up before hook-receipt (aweb-adyk.2), whose retire the receipt's plan names. */
const PREDECESSOR = "39d5a739a878001344dfd8db0e38fe562cddb286";
/** What a kernel runs from: the directories and files the published package ships (package.json `files`). */
const KERNEL_PATHS = ["bin", "lib", "share", "skills", "injects", "docs", "package.json", "package-catalog.json", "packages/record", "packages/client", "packages/tui"];

/** The kernel at PREDECESSOR, extracted from this repository's history → its CLI. */
function predecessorKernel(t) {
  const dir = mkdtempSync(join(tmpdir(), "oats-pre-receipt-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const tar = join(dir, "kernel.tar");
  try { execFileSync("git", ["-C", REPO, "archive", "--format=tar", "-o", tar, PREDECESSOR, "--", ...KERNEL_PATHS], { stdio: ["ignore", "pipe", "pipe"] }); }
  catch (e) { assert.fail(`this test runs the kernel at ${PREDECESSOR}, which this clone's history must hold (a shallow clone does not: git fetch --unshallow): ${String(e.stderr ?? e.message).trim()}`); }
  const kernel = join(dir, "kernel");
  mkdirSync(kernel);
  execFileSync("tar", ["-xf", tar, "-C", kernel]);
  if (existsSync(join(REPO, "node_modules"))) symlinkSync(join(REPO, "node_modules"), join(kernel, "node_modules"), "dir");
  const cli = join(kernel, "bin", "oats.mjs");
  const version = JSON.parse(spawnSync(process.execPath, [cli, "version", "--json"], { encoding: "utf8" }).stdout.trim().split("\n").pop());
  assert.equal(version.features.includes("hook-receipt"), false, "fixture premise: the predecessor has no spawn receipt");
  return cli;
}

/** The publisher: frame 1, effect 1, frame 2, each frame sent only once the one before was acknowledged.
 *  `linger`: when its ack channel closes (its kernel was killed), it records its pid and stays, so its
 *  group is alive when a retire comes. The pid file appears only whole (written aside, then renamed): a
 *  reader that finds it never reads an empty pid, which would be 0, the reader's own group. `fail`: it fails after frame 2. */
const PUBLISHER = `import { appendFileSync, existsSync, readSync, renameSync, writeFileSync, writeSync } from "node:fs"; import { join } from "node:path";
const root = process.env.OATS_ROOT, control = (n) => existsSync(join(root, n));
const ack = () => { let s = ""; const b = Buffer.alloc(1);
  while (!s.endsWith("\\n")) { if (readSync(4, b, 0, 1, null) === 0) { writeFileSync(join(root, "hook-pid.part"), String(process.pid)); renameSync(join(root, "hook-pid.part"), join(root, "hook-pid")); if (control("linger")) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 600000); process.exit(9); } s += b.toString("utf8"); }
  return JSON.parse(s); };
const send = (seq, receipt) => { writeSync(3, JSON.stringify({ seq, receipt }) + "\\n"); ack(); };
send(1, { step: "intended" }); appendFileSync(join(root, "ledger"), "x\\n"); send(2, { step: "done", at: 1 });
if (control("fail")) { console.log(JSON.stringify({ warning: "broke" })); process.exit(3); }
`;
/** The retire hook: what it was handed, and whether the hook's process was alive when it ran. */
const RETIRE = `import { appendFileSync, existsSync, readFileSync } from "node:fs"; import { join } from "node:path"; const root = process.env.OATS_ROOT;
let hookAlive = null;
if (existsSync(join(root, "hook-pid"))) { try { process.kill(Number(readFileSync(join(root, "hook-pid"), "utf8")), 0); hookAlive = true; } catch (e) { hookAlive = e.code === "EPERM"; } }
appendFileSync(join(root, "retire.jsonl"), JSON.stringify({ meta: JSON.parse(process.env.OATS_META), hookAlive }) + "\\n");
if (existsSync(join(root, "retire-fail"))) process.exit(1);
`;
const fixture = (t) => v2Deployment({ souls: { dev: { soul: { work: "directory", capabilities: { "test.rcpt": { from: "here" } } } } },
  capabilities: { "test.rcpt": { manifest: { hooks: { spawn: { command: "p.mjs", required: true }, retire: "r.mjs" }, spawnReceipt: true }, files: { "p.mjs": PUBLISHER, "r.mjs": RETIRE } } }, t });
const homeOf = (fx, name) => join(fx.root, "dev", "instances", name);
const markerOf = (fx, name) => JSON.parse(readFileSync(join(homeOf(fx, name), ".oats-rollback-incomplete.json"), "utf8"));
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === "EPERM"; } };
/** A process as Linux shows it (/proc/<pid>/stat: its state, parent and group), or why it cannot be read. */
const procStat = (pid) => { try { return readFileSync(`/proc/${pid}/stat`, "utf8").trim(); } catch (e) { return e.code; } };
const older = (cli, fx, args) => spawnSync(process.execPath, [cli, ...args], { cwd: fx.dep, env: fx.env, encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
const retired = (fx) => existsSync(join(fx.root, "retire.jsonl")) ? readFileSync(join(fx.root, "retire.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l)) : [];
const row = (marker) => marker.cleanup.capabilityRuntime.find((r) => r.id === "test.rcpt");

test("T19: a kernel with the receipt killed with frame 1 committed; the predecessor retires the home on the same host and scope: it admits hookScope and spawnReceipt, ends the recorded group before any retire hook, and hands the retire hook frame 1, JSON-equal", async (t) => {
  const cli = predecessorKernel(t);
  const fx = fixture(t);
  writeFileSync(join(fx.root, "linger"), "");
  const r = fx.cli(["spawn", "dev", "--name", "dev-19", "--no-launch", "--json"], { env: { OATS_TEST_PROVIDER_DIE_AT: "receipt:committed" } });
  assert.equal(r.signal ?? r.status, r.signal ? "SIGKILL" : 137, r.stdout + r.stderr);
  const marker = markerOf(fx, "dev-19");
  assert.equal(typeof marker.inProgress.hookScope, "object", "the marker carries the member the predecessor does not know");
  assert.equal(row(marker).spawnReceipt, true, "and the row's spawnReceipt");
  assert.deepEqual(marker.cleanup.capabilityMeta, { "test.rcpt": { step: "intended" } });
  await waitUntil(() => existsSync(join(fx.root, "hook-pid")), "the hook to meet its closed ack channel", 10000);
  const hook = Number(readFileSync(join(fx.root, "hook-pid"), "utf8"));
  assert.ok(Number.isSafeInteger(hook) && hook > 0, `fixture premise: the hook recorded its pid, not ${JSON.stringify(readFileSync(join(fx.root, "hook-pid"), "utf8"))}`);
  t.after(() => { try { process.kill(-marker.inProgress.hookPgid, "SIGKILL"); } catch { /* gone */ } });
  assert.equal(alive(hook), true, "fixture premise: the hook's group is alive when the predecessor retires");
  // And its leader, whose start proves the group is this run's: a group whose leader is gone is never
  // signalled (terminateRecordedGroup "unverified"), so without it the predecessor rightly leaves the hook.
  assert.equal(alive(marker.inProgress.hookPgid), true, `fixture premise: the group's leader ${marker.inProgress.hookPgid} is alive when the predecessor retires [${procStat(marker.inProgress.hookPgid)}]`);

  const rr = older(cli, fx, ["retire", "dev-19", "--json"]);
  assert.equal(rr.status, 0, rr.stdout + rr.stderr);
  // A hook still found here is a running orphan, never one awaiting its reaping: the predecessor reads a
  // group as ended only once kill(-pgid, 0) fails, and an unreaped zombie still answers that. What the
  // predecessor said, and the processes as Linux shows them (on Linux /bin/sh forks the hook, so the
  // group's leader is the shell), name the branch it took.
  assert.equal(alive(hook), false, `the predecessor ended the recorded group; hook ${hook} [${procStat(hook)}], leader ${marker.inProgress.hookPgid} (recorded start ${marker.inProgress.hookStart}) [${procStat(marker.inProgress.hookPgid)}]; the predecessor's answer: ${rr.stdout}${rr.stderr}`);
  assert.deepEqual(retired(fx), [{ meta: { step: "intended" }, hookAlive: false }], "before its retire hook ran, which it handed frame 1");
  assert.equal(existsSync(join(fx.root, "ledger")), false, "no effect: frame 1 was never acknowledged");
  assert.equal(existsSync(homeOf(fx, "dev-19")), false);
});

test("T20: the hook failed while its kernel lived, so the quarantine holds the receipt and no live group record; the home moved (restored as a copy at its path) is retired by the predecessor: no signal, a decoy group untouched, the receipt JSON-equal", async (t) => {
  const cli = predecessorKernel(t);
  const fx = fixture(t);
  writeFileSync(join(fx.root, "fail"), "");
  writeFileSync(join(fx.root, "retire-fail"), "");
  const r = fx.cli(["spawn", "dev", "--name", "dev-20", "--no-launch", "--json"]);
  assert.equal(r.status, 1, r.stdout + r.stderr);
  rmSync(join(fx.root, "fail"));
  rmSync(join(fx.root, "retire-fail"));
  const marker = markerOf(fx, "dev-20");
  assert.equal(marker.inProgress, undefined, "no live group record");
  assert.equal(row(marker).spawnReceipt, true);
  assert.deepEqual(marker.cleanup.capabilityMeta, { "test.rcpt": { step: "done", at: 1 } });

  // The move: what a host change or a volume restore does to the home, here a copy put back at the
  // same path (the deployment keeps its path, as the operator move rule requires).
  const home = homeOf(fx, "dev-20"), away = join(fx.base, "moved-dev-20");
  renameSync(home, away);
  execFileSync("cp", ["-Rp", away, home]);
  rmSync(away, { recursive: true, force: true });

  // The decoy: a live process group on the host the home moved to, which says so if it is signalled.
  const decoy = spawnChild("sh", ["-c", `trap 'echo signalled > ${join(fx.base, "decoy-signalled")}; exit 0' TERM HUP INT; sleep 600 & wait`], { detached: true, stdio: "ignore" });
  t.after(() => { try { process.kill(-decoy.pid, "SIGKILL"); } catch { /* gone */ } });
  await waitUntil(() => alive(decoy.pid), "the decoy to start", 10000);

  const rr = older(cli, fx, ["retire", "dev-20", "--json"]);
  assert.equal(rr.status, 0, rr.stdout + rr.stderr);
  assert.deepEqual(retired(fx).at(-1).meta, { step: "done", at: 1 }, "the receipt, JSON-equal");
  assert.equal(alive(decoy.pid), true, "the decoy runs");
  assert.equal(existsSync(join(fx.base, "decoy-signalled")), false, "and was never signalled");
  assert.equal(existsSync(home), false);
});

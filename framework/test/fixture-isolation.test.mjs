import "../scripts/test-file-tmpdir.mjs";
// awebai/oats#816: the shared fixture's host isolation. A suite that builds a deployment gets a short
// base, names and paths sized from that base, an explicit environment for every child it starts, and
// a check that no process it started still works in the base when it is cleaned up. These pin the
// helpers themselves; every suite on v2Deployment exercises them in use.
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, delimiter, dirname, join, sep } from "node:path";
import { FS_LIMITS, assertNoFixtureProcesses, fixtureBase, fixtureEnv, nameOfLength, pathOfLength } from "./helpers/host-fixture.mjs";
import { describeNestedTestFailure } from "./helpers/nested-test-failure.mjs";
import { v2Deployment } from "./helpers/v2-deployment.mjs";
import { creatorPlacement, serverScopePlan } from "../lib/tmux-server-scope.mjs";

/** The creator's placement as a process with `env` would read it (its seams only; no io). */
function creatorPlacementIn(env) {
  const saved = { cgroup: process.env.OATS_TEST_CGROUP, invocation: process.env.INVOCATION_ID };
  process.env.OATS_TEST_CGROUP = env.OATS_TEST_CGROUP; process.env.INVOCATION_ID = "fixture-run-by-a-service";
  try { return creatorPlacement(); }
  finally {
    for (const [k, v] of [["OATS_TEST_CGROUP", saved.cgroup], ["INVOCATION_ID", saved.invocation]]) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
}

const bases = [];
const base = (prefix) => { const b = fixtureBase(prefix); bases.push(b); return b; };
test.after(() => { for (const b of bases) rmSync(b, { recursive: true, force: true }); });
const endLeftover = (pid) => { if (pid) { try { process.kill(pid, "SIGKILL"); } catch { /* gone */ } } };
// A sleep left working in "$1", not this process's child: the subshell is reparented when sh exits.
// $! is known before the subshell has entered "$1", and sleep is exec'd after the cd, so sh prints the
// pid only once ps names the process sleep: a scan run straight after finds it, however loaded the host.
// A subshell that ends first (no "$1": gone, or a zombie on Linux) is reported as ended, with no
// signal: it is not this sh's to signal any more. One still running but not sleep after $2 polls of
// 10 ms (1000 by default) is killed only if ps still shows it, and waited for. Either way sh says so
// on stderr and exits 1, which execFileSync throws, and no pid is published.
const LEAVE_SLEEP = `d=$1; n=\${2:-1000}; (cd "$d" && exec sleep 600) >/dev/null 2>&1 & p=$!; i=0
while [ $i -lt $n ]; do
  case "$(ps -o stat=,comm= -p $p 2>/dev/null)" in
    ""|*Z*) wait $p 2>/dev/null; echo "the leftover sleep ended before it started in $d" >&2; exit 1 ;;
    *[[:space:]]sleep) echo $p; exit 0 ;;
  esac
  sleep 0.01; i=$((i+1))
done
case "$(ps -o stat= -p $p 2>/dev/null)" in ""|*Z*) ;; *) kill -9 $p 2>/dev/null ;; esac
wait $p 2>/dev/null; echo "the leftover sleep did not start in $d within its polls" >&2; exit 1`;
const leaveSleep = (cwd, polls) => Number(execFileSync("sh", ["-c", LEAVE_SLEEP, "sh", cwd, ...(polls === undefined ? [] : [String(polls)])], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim());

test("#816 fixtureBase: under a long TMPDIR the base is a short /tmp directory, realpath'd once", () => {
  const long = realpathSync(mkdtempSync(join(tmpdir(), "oats-a-temporary-directory-longer-than-twenty-")));
  const saved = process.env.TMPDIR;
  process.env.TMPDIR = long;
  try {
    assert.ok(tmpdir().length > 20, "fixture premise: the TMPDIR is long");
    const b = base("oats-x-");
    assert.equal(dirname(b), realpathSync("/tmp"));
    assert.match(basename(b), /^oats-x-/);
    assert.equal(realpathSync(b), b, "the base is its own realpath");
  } finally {
    if (saved === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = saved;
    rmSync(long, { recursive: true, force: true });
  }
});

test("#816 fixtureBase: under a short TMPDIR the base is in it", () => {
  const short = realpathSync(mkdtempSync("/tmp/o")); // /private/tmp/oXXXXXX on macOS: 19 characters
  const saved = process.env.TMPDIR;
  process.env.TMPDIR = short;
  try {
    assert.ok(tmpdir().length <= 20, `fixture premise: ${tmpdir()} is short`);
    assert.equal(dirname(base("oats-y-")), short);
  } finally {
    if (saved === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = saved;
    rmSync(short, { recursive: true, force: true });
  }
});

test("#816 nameOfLength: the requested length, capped below NAME_MAX and below what the base leaves of PATH_MAX", () => {
  const b = base("oats-n-");
  assert.equal(nameOfLength(b, 40).length, 40);
  const capped = nameOfLength(b, 10_000);
  assert.ok(capped.length < FS_LIMITS.name && capped.length > FS_LIMITS.name - 32, `${capped.length}`);
  assert.doesNotMatch(capped, /[/\0]/);
  // A name that long is creatable under the base: the cap is the filesystem's, with room to spare.
  mkdirSync(join(b, capped));
  // Measured from the base: a base close to PATH_MAX leaves less.
  const deep = "/" + "d".repeat(FS_LIMITS.path - 100);
  assert.ok(nameOfLength(deep, 10_000).length < 100);
});

test("#816 pathOfLength: an absolute path under the base of the requested total length, every segment within NAME_MAX, capped below PATH_MAX", () => {
  const b = base("oats-p-");
  const p = pathOfLength(b, b.length + 600);
  assert.equal(p.length, b.length + 600);
  assert.ok(p.startsWith(`${b}${sep}`));
  for (const segment of p.slice(b.length + 1).split(sep)) assert.ok(segment.length > 0 && segment.length < FS_LIMITS.name - 16, `${segment.length}`);
  const capped = pathOfLength(b, 100_000);
  assert.ok(capped.length < FS_LIMITS.path && capped.length > FS_LIMITS.path - 64, `${capped.length}`);
  mkdirSync(capped, { recursive: true });
  assert.throws(() => pathOfLength(b, b.length), /longer than the base/);
});

test("#816 fixtureEnv: HOME and XDG under the base, git without host config, no proxies or harness marker, the scheduler stubs ahead of the host PATH", () => {
  const b = base("oats-e-");
  const saved = { ...process.env };
  Object.assign(process.env, { HTTPS_PROXY: "http://proxy.invalid", http_proxy: "http://proxy.invalid", ALL_PROXY: "x", no_proxy: "x", CLAUDECODE: "1",
    GIT_CONFIG_PARAMETERS: "'credential.helper'='osxkeychain'", GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "credential.helper", GIT_CONFIG_VALUE_0: "store", GIT_ASKPASS: "/bin/echo" });
  let env;
  try { env = fixtureEnv(b, { extra: { OATS_X: "1" } }); } finally { for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k]; Object.assign(process.env, saved); }
  assert.equal(env.HOME, join(b, "home"));
  for (const k of ["XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"]) assert.ok(env[k].startsWith(`${env.HOME}${sep}`), k);
  assert.equal(env.GIT_CONFIG_NOSYSTEM, "1");
  assert.equal(env.GIT_CONFIG_GLOBAL, "/dev/null");
  assert.equal(env.GIT_TERMINAL_PROMPT, "0");
  for (const k of ["HTTPS_PROXY", "http_proxy", "ALL_PROXY", "no_proxy", "CLAUDECODE", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_ASKPASS"]) assert.equal(k in env, false, k);
  assert.equal(env.OATS_X, "1", "extra is applied");
  const [first, ...rest] = env.PATH.split(delimiter);
  assert.equal(first, join(b, "fixture-bin"));
  assert.equal(rest.join(delimiter), process.env.PATH, "then the host PATH");
  // git reads no host configuration: no credential helper, whatever the host's git config says.
  const helper = spawnSync("git", ["config", "--get", "credential.helper"], { env, encoding: "utf8" });
  assert.equal(helper.stdout, "");
  // A kernel the fixture starts never judges itself inside a systemd service, whatever runs the suite
  // (a CI job in a service): it starts no systemd-run of the host's (#915).
  assert.deepEqual(serverScopePlan(creatorPlacementIn(env)), { wrap: false });
  assert.match(env.OATS_TEST_CGROUP, /^0::\/.*\.scope\n$/);
  // Its agents' harnesses are launched in scopes through the fixture's systemd-run, which runs the
  // command as a scope would and asks no service manager: never through the host's user manager.
  assert.equal(env.OATS_TEST_SYSTEM_TOOL_DIRS, join(b, "fixture-system-tools"));
  assert.equal(spawnSync(join(env.OATS_TEST_SYSTEM_TOOL_DIRS, "systemd-run"), ["--user", "--scope", "--unit", "u", "--", join(env.OATS_TEST_SYSTEM_TOOL_DIRS, "env"), "sh", "-c", "echo ran"], { encoding: "utf8" }).stdout, "ran\n");
  // The host's service manager is never asked: the fixture's launchctl and systemctl answer "not loaded".
  for (const [tool, args] of [["launchctl", ["print", "gui/501/ai.oats.schedule"]], ["systemctl", ["--user", "is-active", "oats-schedule.timer"]]]) {
    const r = spawnSync(tool, args, { env, encoding: "utf8" });
    assert.equal(r.status, 3, tool);
    assert.equal(r.stdout.trim(), "inactive", tool);
  }
});

test("#816 assertNoFixtureProcesses: fails naming a process left working in the base, passes once it is gone", async () => {
  const b = base("oats-l-");
  mkdirSync(join(b, "work"));
  assertNoFixtureProcesses(b);
  // Not this process's child: the scan, as the kernel's own, leaves out its caller and its children.
  const pid = leaveSleep(join(b, "work"));
  try {
    assert.throws(() => assertNoFixtureProcesses(b, { settleMs: 200 }), (e) => e.message.includes(`pid ${pid} sleep`) && e.message.includes(b));
  } finally { process.kill(pid, "SIGKILL"); }
  assertNoFixtureProcesses(b);
});

test("assertNoFixtureProcesses: a process that is still ending, as a pane's shell on a loaded host, is waited for", () => {
  const b = base("oats-e-"), pid = leaveSleep(b);
  try {
    // From outside: the check blocks this process while it waits.
    execFileSync("sh", ["-c", `(sleep 4; kill -9 ${pid}) >/dev/null 2>&1 &`], { cwd: "/" });
    assertNoFixtureProcesses(b);
  } finally { endLeftover(pid); }
});

test("leaveSleep: a sleep that cannot start in its directory is a setup failure, and no pid is published", () => {
  const b = base("oats-n-");
  // The error path for a child that ended, which signals nothing: not the polls' path, which may kill.
  assert.throws(() => leaveSleep(join(b, "missing")), (e) => e.status === 1 && e.stdout === "" && /ended before it started in/.test(e.stderr) && !/within its polls/.test(e.stderr));
});

test("leaveSleep: a sleep not seen running before the polls run out is a setup failure, and the child is ended", () => {
  const b = base("oats-w-");
  assert.throws(() => leaveSleep(b, 0), (e) => e.status === 1 && e.stdout === "" && /did not start in .* within its polls/.test(e.stderr));
  assertNoFixtureProcesses(b);
});

test("#816 assertNoFixtureProcesses: works whatever PATH the test gives the kernel, one without lsof included", () => {
  const b = base("oats-q-");
  const pid = leaveSleep(b);
  const saved = process.env.PATH;
  process.env.PATH = join(b, "no-tools");
  try {
    // A settle long enough that the check waits between scans at least once, on any host.
    assert.throws(() => assertNoFixtureProcesses(b, { settleMs: 5000 }), (e) => e.message.includes(`pid ${pid} sleep`));
  } finally { process.env.PATH = saved; process.kill(pid, "SIGKILL"); }
});

test("#816 v2Deployment: an in-process call creates nothing, before or after cleanup, and leaves the scheduler stubs as they are", async (t) => {
  const fx = v2Deployment({ t });
  try {
    const stub = join(fx.base, "fixture-bin", "launchctl");
    const before = statSync(stub).mtimeMs;
    await fx.inEnv(() => {});
    assert.equal(statSync(stub).mtimeMs, before, "the stub is not rewritten");
  } finally { fx.cleanup(); }
  await fx.inEnv(() => {});
  assert.equal(existsSync(fx.base), false, "nothing is recreated under a removed base");
});

test("#816 v2Deployment: its base, its children's environment and its in-process calls follow the fixture rules, and its cleanup checks for leftover processes", async (t) => {
  const fx = v2Deployment({ t });
  let leftover;
  try {
    // Short: the file's own directory and one name. That directory holds the file's number in its run
    // (/private/tmp/ot-XXXXXX/289 on macOS), so up to four digits count here.
    assert.ok(fx.base.length < 45, fx.base);
    assert.equal(fx.env.GIT_CONFIG_GLOBAL, "/dev/null");
    assert.equal(fx.env.PATH.split(delimiter)[1], join(fx.base, "fixture-bin"), "its inert harnesses, then the stubs");
    const saved = process.env.HTTPS_PROXY;
    process.env.HTTPS_PROXY = "http://proxy.invalid";
    try {
      const seen = await fx.inEnv(() => ({ proxy: process.env.HTTPS_PROXY, global: process.env.GIT_CONFIG_GLOBAL, first: process.env.PATH.split(delimiter)[0] }));
      assert.deepEqual(seen, { proxy: undefined, global: "/dev/null", first: join(fx.base, "fixture-bin") });
      assert.equal(process.env.HTTPS_PROXY, "http://proxy.invalid", "restored afterwards");
    } finally { if (saved === undefined) delete process.env.HTTPS_PROXY; else process.env.HTTPS_PROXY = saved; }
    leftover = leaveSleep(fx.dep);
    assert.throws(() => fx.cleanup(), (e) => e.message.includes(`pid ${leftover} sleep`));
    assert.equal(existsSync(fx.base), false, "the base is removed even when the check fails");
  } finally {
    endLeftover(leftover);
    rmSync(fx.base, { recursive: true, force: true });
  }
});

// awebai/oats#830: the fixture registers its own cleanup on the test context it is given, so a test
// that fails or is cut short still removes its base. A failing test cannot be observed from inside
// itself: each case runs as the one test of a child `node --test`, which records what it made.
const V2_DEPLOYMENT = new URL("./helpers/v2-deployment.mjs", import.meta.url).href;
function nestedTest(body, options = {}) {
  const dir = base("oats-c-");
  const file = join(dir, "nested.test.mjs");
  const record = join(dir, "record.json");
  writeFileSync(file, `import ${JSON.stringify(new URL("../scripts/test-file-tmpdir.mjs", import.meta.url).href)};
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { v2Deployment } from ${JSON.stringify(V2_DEPLOYMENT)};
const record = (seen) => writeFileSync(${JSON.stringify(record)}, JSON.stringify(seen));
// A process left working in \`cwd\`, not the test's child: the leftover check finds it.
const leaveSleep = (cwd) => Number(execFileSync("sh", ["-c", ${JSON.stringify(LEAVE_SLEEP)}, "sh", cwd], { encoding: "utf8" }).trim());
test("nested", ${JSON.stringify(options)}, ${body});
`);
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT; // never let a nested node --test think it is recursive
  const r = spawnSync(process.execPath, ["--test", "--test-reporter=tap", file], { env, encoding: "utf8", timeout: 120000 });
  const seen = existsSync(record) ? JSON.parse(readFileSync(record, "utf8")) : {};
  if (seen.base) bases.push(seen.base); // a base the child left is still removed here
  return { r, seen, why: describeNestedTestFailure(r) };
}

for (const [how, body, options, failure] of [
  ["throws", `(t) => { const fx = v2Deployment({ t }); record({ base: fx.base }); throw new Error("deliberate failure"); }`, {}, /deliberate failure/],
  ["rejects", `async (t) => { const fx = v2Deployment({ t }); record({ base: fx.base }); await Promise.reject(new Error("deliberate rejection")); }`, {}, /deliberate rejection/],
  // The interval keeps the event loop alive until the timeout: with nothing pending, Node 22 cancels
  // the test as soon as the loop drains, before its timeout fires.
  ["hits its timeout", `async (t) => { const fx = v2Deployment({ t }); record({ base: fx.base }); const alive = setInterval(() => {}, 100); t.after(() => clearInterval(alive)); await new Promise(() => {}); }`, { timeout: 1000 }, /timed out after 1000ms/],
]) {
  test(`#830 v2Deployment({ t }): a test that ${how} leaves no base`, () => {
    const { r, seen, why } = nestedTest(body, options);
    assert.equal(r.status, 1, `the child test fails, as intended\n${why}`);
    assert.match(r.stdout, failure, why);
    assert.doesNotMatch(r.stdout, /processes still work in the fixture/, why);
    assert.ok(seen.base, `the child recorded its base\n${why}`);
    assert.equal(existsSync(seen.base), false, `the failed test's base ${seen.base} is removed`);
  });
}

test("#830 v2Deployment({ t }): an explicit fx.cleanup() and the test's own t.after(fx.cleanup) run with the registered one: one check, no error", () => {
  // The first cleanup fails on a leftover. A second check would find it again (a scan still sees a
  // process whose cwd was removed), so a child that passes ran one.
  const { r, seen, why } = nestedTest(`(t) => {
    const fx = v2Deployment({ t });
    t.after(fx.cleanup);
    const pid = leaveSleep(fx.dep);
    record({ base: fx.base, pid });
    assert.throws(() => fx.cleanup(), (e) => e.message.includes(\`pid \${pid} sleep\`));
    fx.cleanup();
  }`);
  try {
    assert.equal(r.status, 0, why);
    assert.ok(seen.pid, why);
    assert.equal(existsSync(seen.base), false);
  } finally { endLeftover(seen.pid); }
});

test("#830 fx.beforeCleanup: a process the test left on purpose, ended through it, passes the check", () => {
  const { r, seen, why } = nestedTest(`(t) => {
    const fx = v2Deployment({ t });
    const pid = leaveSleep(fx.dep);
    record({ base: fx.base, pid });
    fx.beforeCleanup(() => process.kill(pid, "SIGKILL"));
  }`);
  try {
    assert.equal(r.status, 0, why);
    assert.ok(seen.pid, why);
    assert.equal(existsSync(seen.base), false);
  } finally { endLeftover(seen.pid); }
});

test("#830 fx.beforeCleanup: the same process ended by a t.after added after the fixture fails the check, which runs first", () => {
  const { r, seen, why } = nestedTest(`(t) => {
    const fx = v2Deployment({ t });
    const pid = leaveSleep(fx.dep);
    record({ base: fx.base, pid });
    t.after(() => process.kill(pid, "SIGKILL"));
  }`);
  try {
    assert.equal(r.status, 1, why);
    assert.ok(seen.pid, why);
    assert.match(r.stdout, new RegExp(`processes still work in the fixture .*pid ${seen.pid} sleep`), why);
    assert.equal(existsSync(seen.base), false);
  } finally { endLeftover(seen.pid); }
});

test("#830 fx.beforeCleanup: every function runs in order even when one throws, the cleanup still runs, then the first error is thrown", (t) => {
  const fx = v2Deployment({ t });
  const ran = [];
  fx.beforeCleanup(() => { ran.push(1); throw new Error("first"); });
  fx.beforeCleanup(() => { ran.push(2); throw new Error("second"); });
  fx.beforeCleanup(() => { ran.push(3); });
  assert.throws(() => fx.cleanup(), { message: "first" });
  assert.deepEqual(ran, [1, 2, 3]);
  assert.equal(existsSync(fx.base), false, "the base is removed");
  fx.cleanup(); // a cleanup that threw is done: a later call returns quietly
  assert.deepEqual(ran, [1, 2, 3], "and runs nothing again");
  assert.throws(() => fx.beforeCleanup(() => {}), /already cleaned up/, "a function that could no longer run is refused");
});

test("#830 fx.beforeCleanup: a function is synchronous; one that returns a promise fails the cleanup by name, which still runs", (t) => {
  const fx = v2Deployment({ t });
  fx.beforeCleanup(async () => { throw new Error("never seen"); });
  assert.throws(() => fx.cleanup(), /beforeCleanup functions are synchronous/);
  assert.equal(existsSync(fx.base), false, "the base is removed");
});

test("#830 v2Deployment: a fixture whose construction fails removes what it made", () => {
  // A private short TMPDIR holds the base (fixtureBase uses it), so nothing else's base is counted.
  const own = realpathSync(mkdtempSync("/tmp/o"));
  const saved = process.env.TMPDIR;
  process.env.TMPDIR = own;
  try {
    assert.throws(() => v2Deployment({ capabilityDirs: { x: join(own, "no-such-dir") } }), { code: "ENOENT" });
    assert.deepEqual(readdirSync(own), [], "no base is left");
  } finally {
    if (saved === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = saved;
    rmSync(own, { recursive: true, force: true });
  }
});

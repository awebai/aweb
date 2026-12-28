#!/usr/bin/env node
// `aweb restart <agent>` with a built release
// (framework/docs/execution-targets.md, "Restart with the conversation"):
//
//   scripts/build-aweb-dev-pair.sh --version 0.0.0-dev.restart --out <new folder>
//   node scripts/test-agent-restart.mjs <new folder>/stage/aweb [--long]
//
// One organization's directory, and agents that the release's own framework
// starts in tmux, with a program that only waits in the place of Claude and
// writes down how it was started. The run shows what a stop and a start do
// today, a restart that keeps the conversation, one that waits for the end of
// a turn, those that refuse and stop nothing, and one that is asked for an
// empty conversation. `--long` adds a turn that does not end, which takes the
// whole two minutes.
//
// It asks no registry and no hosted service, and it ends all that it started.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import { fixtureBase, fixtureEnv, noLoginShell, privateTmuxTmpdir, removeTmuxTmpdir } from "../framework/test/helpers/host-fixture.mjs";
import { nativeHistoryPath } from "../framework/packages/record/lib/native-history.mjs";

const [given, long] = process.argv.slice(2);
assert.ok(given && (long === undefined || long === "--long"), "give the release's aweb: node scripts/test-agent-restart.mjs <folder>/stage/aweb [--long]");
const AWEB = realpathSync(resolve(given));
const OATS_PACKAGE = fileURLToPath(new URL("../framework/oats-package", import.meta.url));

const started = Date.now();
const say = (text) => console.log(`${((Date.now() - started) / 1000).toFixed(1).padStart(6)} s  ${text}`);

// ---- an organization's directory ----------------------------------------------------------------
const base = fixtureBase("restart-"), tmux = privateTmuxTmpdir();
const quietly = { env: { ...fixtureEnv(base), GIT_AUTHOR_NAME: "Test", GIT_AUTHOR_EMAIL: "test@acme.example", GIT_COMMITTER_NAME: "Test", GIT_COMMITTER_EMAIL: "test@acme.example" }, encoding: "utf8" };
const git = (cwd, ...args) => execFileSync("git", ["-c", "init.defaultBranch=main", "-c", "gc.auto=0", "-c", "maintenance.auto=false", ...args], { cwd, ...quietly }).trim();
/** A bare repository of what `fill` writes. */
function repository(name, fill) {
  const bare = join(base, `${name}.git`), seed = join(base, name);
  mkdirSync(seed);
  git(base, "init", "-q", "--bare", bare);
  git(base, "init", "-q", seed);
  fill(seed);
  git(seed, "add", "-A"); git(seed, "commit", "-qm", name); git(seed, "push", "-q", bare, "HEAD:main");
  return { url: pathToFileURL(bare).href, commit: git(seed, "rev-parse", "HEAD") };
}
const souls = repository("souls", (seed) => {
  mkdirSync(join(seed, "souls", "helper"), { recursive: true });
  writeFileSync(join(seed, "souls", "helper", "soul.yaml"), "schemaVersion: 2\nname: helper\ndescription: Waits.\nwork: directory\nmessaging: none\nlaunch:\n  harness: claude\n  model: claude-test-1\n");
  writeFileSync(join(seed, "souls", "helper", "AGENTS.md"), "# helper\n");
});
const pack = repository("pack", (seed) => cpSync(OATS_PACKAGE, join(seed, "framework", "oats-package"), { recursive: true, verbatimSymlinks: true }));
writeFileSync(join(base, "catalog.json"), JSON.stringify({ packages: { "oats.framework": { url: pack.url, ref: "framework/v1.32.0", path: "framework/oats-package",
  pair: { version: `1.32.0+${pack.commit.slice(0, 12)}`, commit: pack.commit } } } }));
const dir = join(base, "acme"), bin = join(base, "bin");
mkdirSync(dir); mkdirSync(bin, { recursive: true });
writeFileSync(join(dir, "aweb-org.yaml"), `organization: acme.example\nrepositories: [${souls.url}]\nteams:\n  product: { souls: [helper] }\n`);
writeFileSync(join(bin, "claude"), "#!/bin/sh\necho \"$$ $*\" >> starts.log\necho waiting\nexec sleep 900\n");
chmodSync(join(bin, "claude"), 0o755);
const env = fixtureEnv(base, { extra: { OATS_HOME_DIR: join(base, "oats"), OATS_REMOTE_CACHE: join(base, "cache"), OATS_PACKAGE_CATALOG: join(base, "catalog.json"),
  TMUX_TMPDIR: tmux, OATS_TEST_LOGIN_SHELL: noLoginShell(base) } });
env.PATH = `${bin}:${env.PATH}`;

/** Runs the release's aweb → its exit code, its JSON answer and what it said beside it. */
function begin(...args) {
  const child = spawn(AWEB, args, { cwd: dir, env, stdio: ["ignore", "pipe", "pipe"] });
  const run = { out: "", said: "" };
  child.stdout.on("data", (chunk) => { run.out += chunk; });
  child.stderr.on("data", (chunk) => { run.said += chunk; });
  run.ended = new Promise((done) => child.once("close", (exit) => {
    let answer;
    try { answer = JSON.parse(run.out); } catch { answer = null; }
    done({ exit, answer, out: run.out, said: run.said });
  }));
  return run;
}
const aweb = (...args) => begin(...args).ended;
async function done(...args) {
  const run = await aweb(...args);
  assert.equal(run.exit, 0, `aweb ${args.join(" ")}: ${run.out}${run.said}`);
  return run;
}
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };

// ---- an agent -----------------------------------------------------------------------------------
const agents = [];
async function agent(name, ...more) {
  await done("spawn", "helper", "--team", "product", "--name", name, ...more);
  const home = join(dir, "agents", "helper", "instances", name), log = join(home, "starts.log");
  const starts = () => (existsSync(log) ? readFileSync(log, "utf8").trim().split("\n") : []);
  for (const end = Date.now() + 20_000; !starts().length;) { assert.ok(Date.now() < end, `${name} does not run`); await sleep(50); }
  const it = {
    name, home, starts,
    pid: () => Number(starts().at(-1).split(" ")[0]),
    /** What Claude keeps of a conversation, in the folder that the start's own record names. */
    talks: (id) => {
      const history = nativeHistoryPath(home), receipt = readdirSync(history).find((file) => file !== "history.json" && file.endsWith(".json"));
      const folder = join(JSON.parse(readFileSync(join(history, receipt), "utf8")).locations[0], home.replace(/[^A-Za-z0-9]/g, "-"));
      mkdirSync(folder, { recursive: true });
      writeFileSync(join(folder, `${id}.jsonl`), `${JSON.stringify({ type: "user", cwd: home, sessionId: id, timestamp: new Date().toISOString(), message: { role: "user", content: "hello" } })}\n`);
    },
    /** What Claude's own hook writes when a turn starts or ends. */
    turn: (event) => {
      const file = join(home, ".oats", "turn.json");
      writeFileSync(`${file}.next`, JSON.stringify({ event, at: new Date().toISOString() }));
      renameSync(`${file}.next`, file);
    },
  };
  agents.push(it);
  return it;
}
/** Asserts that a restart was refused with `code`, and that the same program runs on. */
function refused(run, it, pid, code) {
  assert.deepEqual([run.exit, run.answer?.ok, run.answer?.error?.code, run.answer?.error?.details?.running], [1, false, code, true], run.out + run.said);
  assert.deepEqual([it.pid(), alive(pid)], [pid, true], "nothing was stopped");
  say(`  exit 1, ${code}: "${run.answer.error.message}"`);
  say(`  the same program runs on (pid ${pid}), and nothing was started`);
}
const CONVERSATION = "aaaaaaaa-bbbb-cccc-dddd-000000000001";

let failed;
try {
  say(`release: ${(await done("version")).out.trim().split("\n")[0]}`);
  const lead = await agent("lead"), child = await agent("child", "--parent", "lead"), childPid = child.pid();
  lead.talks(CONVERSATION);
  lead.turn("turn-end");
  say(`lead runs, with a conversation; it started child (pid ${childPid})`);

  say("before: aweb stop lead --no-recursive, then aweb start lead");
  await done("stop", "lead", "--no-recursive");
  await done("start", "lead");
  assert.doesNotMatch(lead.starts().at(-1), /--resume/);
  say(`  the program starts with "${lead.starts().at(-1).replace(/^\d+ /, "")}": an empty conversation`);

  say("aweb restart lead");
  lead.turn("turn-end");
  let old = lead.pid(), at = Date.now();
  const kept = await done("restart", "lead", "--json");
  assert.equal(kept.answer.result.resume.sessionId, CONVERSATION);
  assert.ok(lead.starts().at(-1).includes(`--resume ${CONVERSATION}`), lead.starts().at(-1));
  assert.deepEqual([alive(old), alive(lead.pid()), child.pid(), alive(childPid)], [false, true, childPid, true]);
  say(`  exit 0 after ${((Date.now() - at) / 1000).toFixed(1)} s: ${JSON.stringify({ resume: kept.answer.result.resume, restart: kept.answer.result.restart })}`);
  say(`  the program starts with "--resume ${CONVERSATION}"; child runs on (pid ${childPid})`);

  say("aweb restart lead, while a turn of it runs that ends after 4 s");
  lead.turn("turn-start");
  old = lead.pid();
  const waiting = begin("restart", "lead", "--json");
  await sleep(4_000);
  assert.equal(alive(old), true, "the turn is not cut");
  lead.turn("turn-end");
  const waited = await waiting.ended;
  assert.equal(waited.exit, 0, waited.out + waited.said);
  assert.ok(waited.answer.result.restart.waitedMs > 0 && waited.answer.result.restart.cut === false);
  say(`  "${waited.said.trim().split("\n")[0]}"`);
  say(`  exit 0: ${JSON.stringify(waited.answer.result.restart)}`);

  say("aweb restart fresh, an agent with no conversation yet");
  const fresh = await agent("fresh"), freshPid = fresh.pid();
  fresh.turn("turn-end");
  refused(await aweb("restart", "fresh", "--json"), fresh, freshPid, "E_CONTINUE_UNAVAILABLE");
  assert.equal(fresh.starts().length, 1);

  say("aweb restart fresh --empty");
  const emptied = await done("restart", "fresh", "--empty", "--json");
  assert.deepEqual([emptied.answer.result.resume, emptied.answer.result.restart.wasRunning, alive(freshPid), alive(fresh.pid())], [undefined, true, false, true]);
  assert.doesNotMatch(fresh.starts().at(-1), /--resume/);
  say(`  exit 0: ${JSON.stringify(emptied.answer.result.restart)}; the program starts with "${fresh.starts().at(-1).replace(/^\d+ /, "")}"`);

  for (const [args, code] of [[["restart", "nobody", "--json"], "E_SESSION_UNKNOWN"], [["restart", "lead", "--model", "claude-test-2", "--json"], "E_BAD_ARGS"]]) {
    const wrong = await aweb(...args);
    say(`aweb ${args.join(" ")}: exit ${wrong.exit}, ${wrong.answer?.error?.code}`);
    assert.deepEqual([wrong.exit !== 0, wrong.answer?.error?.code], [true, code], wrong.out + wrong.said);
  }

  if (long) {
    say("aweb restart lead, while a turn of it runs that does not end");
    lead.turn("turn-start");
    old = lead.pid();
    at = Date.now();
    refused(await aweb("restart", "lead", "--json"), lead, old, "E_TURN_RUNNING");
    say(`  after ${((Date.now() - at) / 1000).toFixed(1)} s`);
    const now = await done("restart", "lead", "--now", "--json");
    assert.equal(now.answer.result.restart.cut, true);
    say(`aweb restart lead --now: exit 0: ${JSON.stringify(now.answer.result.restart)}`);
  }
} catch (error) {
  failed = error;
} finally {
  for (const { name } of agents) await aweb("stop", name, "--no-recursive");
  assert.ok(agents.every((it) => !alive(it.pid())), "an agent of this run still runs");
  removeTmuxTmpdir(tmux);
  rmSync(base, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
}
if (failed) throw failed;
say("passed");

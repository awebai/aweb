import "../scripts/test-file-tmpdir.mjs";
// Feature thread-tie: an agent tied to the thread that it works for, and its live state on a status row
// (lib/thread-tie.mjs, lib/live-state.mjs), and the record of the souls of its team that may hold top-level
// threads (lib/team-souls.mjs), which the aweb client reads beside `topLevelThreads`.
//
// What is pinned here:
// - spawn: `--for-thread <uuid>` with `--thread-title` or `--doing` (and `--for-task` with `--doing` only)
//   records `forThread` in instance.json, normalized; each wrong use is refused E_BAD_ARGS in its own
//   words before anything is written; a preview records nothing; a home spawned without it has no key;
<<<<<<< HEAD
// - the record is kept across a stop and a start, an `instance upgrade --members` and its undo;
=======
// - the record is kept across a stop and a start;
>>>>>>> origin/one-organisation
// - status: every row has `forThread`, the checked record or null (a home with none, a record of any
//   other shape); and `liveState`: working, idle, stopped, failed (a start that failed to launch, a
//   quarantined home) or null (not known), the failed start's record removed by the next start that
//   succeeds, and never written by a refusal that tried nothing;
// - an organisation's spawn records `teamTopLevelThreads`, the sorted souls of the agent's team that say
<<<<<<< HEAD
//   `threads.topLevel: true` (`[]` for none), and `instance upgrade --members` writes it again when it
//   changed (its plan's `teamTopLevelThreads: {from, to}`).
=======
//   `threads.topLevel: true` (`[]` for none).
>>>>>>> origin/one-organisation
import test from "node:test";
import assert from "node:assert/strict";
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import { CLI, git, v2Deployment } from "./helpers/v2-deployment.mjs";
<<<<<<< HEAD
import { briefingCore } from "./helpers/briefing-core.mjs";
import { LOST, providerDeployment } from "./helpers/session-provider-fixture.mjs";
import { contentDigest } from "../lib/remote.mjs";
import { writeLock } from "../lib/packages.mjs";
import { planUpgrade, applyUpgrade } from "../lib/instance-upgrade.mjs";
=======
import { LOST, providerDeployment } from "./helpers/session-provider-fixture.mjs";
>>>>>>> origin/one-organisation
import { startInstanceSession, stopInstanceSession } from "../lib/core.mjs";
import { KERNEL_FEATURES } from "../lib/kernel-features.mjs";
import { COMMAND_FLAGS } from "../lib/command-flags.mjs";
import { THREAD_TIE_FEATURE, THREAD_TIE_FLAGS, forThreadOfFlags, forThreadRow, readForThread, threadText } from "../lib/thread-tie.mjs";
import { LIVE_STATE, START_FAILED_FILE, isStartFailure, liveStateOf, readStartFailed } from "../lib/live-state.mjs";
import { recordedTeamTopLevelThreads, sameTeamTopLevelThreads, teamTopLevelThreadsOf, withTeamTopLevelThreads } from "../lib/team-souls.mjs";

const THREAD = "0b5c3f2e-8d41-4c7a-9e6f-1a2b3c4d5e6f";
const json = (p) => JSON.parse(readFileSync(p, "utf8"));
const metaOf = (home) => json(join(home, "instance.json"));
const rowsOf = (fx) => {
  const r = fx.cli(["status", "--json"]);
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout).agents.flatMap((agent) => agent.instances);
};
const rowOf = (fx, name) => rowsOf(fx).find((row) => row.instance === name);
const homesOf = (fx, soul) => (existsSync(join(fx.root, soul, "instances")) ? readdirSync(join(fx.root, soul, "instances")).filter((n) => !n.startsWith(".")).sort() : []);

test("the feature is listed, and spawn defines its four flags", () => {
  assert.equal(THREAD_TIE_FEATURE, "thread-tie");
  assert.ok(KERNEL_FEATURES.includes(THREAD_TIE_FEATURE));
  const spawn = COMMAND_FLAGS.find((c) => c.command === "spawn");
  for (const flag of THREAD_TIE_FLAGS) assert.ok(spawn.values.includes(flag), flag);
});

test("the flags give the record, or the refusal's words", () => {
  const ok = (flags) => { const r = forThreadOfFlags(flags); assert.equal(r.problem, undefined, JSON.stringify(flags)); return r.record; };
  const no = (flags) => { const r = forThreadOfFlags(flags); assert.equal(r.record, undefined, JSON.stringify(flags)); return r.problem; };
  assert.equal(ok({}), null, "no tie");
  assert.deepEqual(ok({ forThread: THREAD, threadTitle: "  Fix\tthe   sidebar \n" }), { conversationId: THREAD, opensThread: true, title: "Fix the sidebar", doing: null, task: null });
  assert.deepEqual(ok({ forThread: THREAD, doing: "Review of the fix" }), { conversationId: THREAD, opensThread: false, title: null, doing: "Review of the fix", task: null });
  assert.deepEqual(ok({ forThread: THREAD, doing: "Review", forTask: "task-d13-28" }), { conversationId: THREAD, opensThread: false, title: null, doing: "Review", task: "task-d13-28" });
  // Cut at 60 code points, then trimmed: an astral character counts as one.
  const long = `${"é".repeat(30)}${"😀".repeat(29)} tail`;
  assert.equal(ok({ forThread: THREAD, threadTitle: long }).title, `${"é".repeat(30)}${"😀".repeat(29)}`);
  assert.equal([...threadText("a".repeat(59) + " b")].length, 59, "a space left at the cut is trimmed");

  assert.equal(no({ threadTitle: "x" }), "--thread-title goes with --for-thread <conversation_id>");
  assert.equal(no({ doing: "x" }), "--doing goes with --for-thread <conversation_id>");
  assert.equal(no({ forTask: "t-1" }), "--for-task goes with --for-thread <conversation_id>");
  assert.equal(no({ forThread: true, doing: "x" }), "--for-thread needs a conversation id (a lowercase UUID)");
  assert.equal(no({ forThread: "  ", doing: "x" }), "--for-thread needs a conversation id (a lowercase UUID)");
  for (const bad of [THREAD.toUpperCase(), `${THREAD}0`, THREAD.replaceAll("-", ""), "thr_1"]) {
    assert.equal(no({ forThread: bad, doing: "x" }), `--for-thread ${JSON.stringify(bad)} is not a conversation id: a lowercase UUID, 8-4-4-4-12 hexadecimal digits`);
  }
  assert.equal(no({ forThread: THREAD, threadTitle: "a", doing: "b" }), "--thread-title and --doing exclude each other: --thread-title when the agent opens its own thread under the thread, --doing when it works for the thread and opens none");
  assert.equal(no({ forThread: THREAD }), "--for-thread needs --thread-title <title> (the agent opens its own thread under it) or --doing <what it does there> (it opens none)");
  assert.equal(no({ forThread: THREAD, forTask: "t-1" }), "--for-thread needs --thread-title <title> (the agent opens its own thread under it) or --doing <what it does there> (it opens none)");
  assert.equal(no({ forThread: THREAD, threadTitle: "a", forTask: "t-1" }), "--for-task goes only with --doing: an agent that opens its own thread names its Task there");
  for (const empty of [true, "", " \t\n "]) {
    assert.equal(no({ forThread: THREAD, threadTitle: empty }), "--thread-title needs a title");
    assert.equal(no({ forThread: THREAD, doing: empty }), "--doing needs what the agent does there");
  }
  assert.equal(no({ forThread: THREAD, doing: "x", forTask: true }), `--for-task needs a Task's slug: lowercase letters, digits and dashes, at most 64, not starting with a dash, and never "none"`);
  for (const bad of ["none", "-t", "Task-1", "t_1", "a".repeat(65), ""]) {
    assert.equal(no({ forThread: THREAD, doing: "x", forTask: bad }), `--for-task ${JSON.stringify(bad)} is not a Task's slug: lowercase letters, digits and dashes, at most 64, not starting with a dash, and never "none"`);
  }
  assert.equal(ok({ forThread: THREAD, doing: "x", forTask: "a".repeat(64) }).task, "a".repeat(64));
});

test("a record reaches a row only in its exact shape", () => {
  const opens = { conversationId: THREAD, opensThread: true, title: "Fix the sidebar", doing: null, task: null };
  const works = { conversationId: THREAD, opensThread: false, title: null, doing: "Review", task: "t-1" };
  assert.deepEqual(readForThread(opens), opens);
  assert.deepEqual(readForThread(works), works);
  assert.deepEqual(readForThread({ ...works, task: null }), { ...works, task: null });
  assert.deepEqual(forThreadRow({ forThread: works }), { forThread: works });
  for (const bad of [
    undefined, null, "x", [], {}, { ...opens, extra: 1 }, (({ task: _t, ...rest }) => rest)(opens),
    { ...opens, conversationId: THREAD.toUpperCase() }, { ...opens, opensThread: "true" }, { ...opens, title: "" },
    { ...opens, title: "  padded " }, { ...opens, title: "two  spaces" }, { ...opens, title: "x".repeat(61) },
    { ...opens, doing: "also" }, { ...opens, task: "t-1" }, { ...works, title: "also" }, { ...works, doing: null },
    { ...works, task: "none" }, { ...works, task: "Bad" }, { ...works, task: 1 },
  ]) {
    assert.equal(readForThread(bad), null, JSON.stringify(bad));
    assert.deepEqual(forThreadRow({ forThread: bad }), { forThread: null }, JSON.stringify(bad));
  }
  assert.deepEqual(forThreadRow({}), { forThread: null });
  assert.deepEqual(forThreadRow(undefined), { forThread: null });
});

test("a row's live state: the session first, then a known failure, then what running says", () => {
  assert.deepEqual(Object.values(LIVE_STATE).sort(), ["failed", "idle", "stopped", "working"]);
  const cases = [
    [{ running: true, activity: "working" }, false, "working"],
    [{ running: true, activity: "idle" }, false, "idle"],
    [{ running: true, activity: null }, false, "idle"],
    [{ running: true }, false, "idle"],
    [{ running: true }, true, "idle"],
    // A provider session that is there whatever its running: the activity key says so.
    [{ running: null, activity: "idle" }, false, "idle"],
    [{ running: false, activity: "working" }, true, "working"],
    [{ running: false }, true, "failed"],
    [{ running: null }, true, "failed"],
    [{ running: false }, false, "stopped"],
    [{ running: false, runtimeState: "shell" }, false, "stopped"],
    [{ running: null, runtimeState: "unreachable" }, false, null],
    [{}, false, null],
  ];
  for (const [row, failed, expected] of cases) assert.equal(liveStateOf(row, { failed }), expected, JSON.stringify([row, failed]));
  for (const code of ["E_SESSION_START_FAILED", "E_SPAWN_LAUNCH_FAILED", "E_LAUNCH_PREPARATION", "E_HARNESS_UNAVAILABLE", "E_BACKEND_NOT_READY", "E_BACKEND_VERSION"]) assert.equal(isStartFailure(code), true, code);
  for (const code of ["E_SESSION_RUNNING", "E_LIFECYCLE_BUSY", "E_BAD_ARGS", "E_RETIRE_PENDING", undefined, null, "E_BACKEND_"]) assert.equal(isStartFailure(code), false, String(code));
});

test("the souls of a team that may hold top-level threads, from a discovery", () => {
  const soul = (name, topLevel) => ({ name, definition: topLevel === undefined ? {} : { threads: { topLevel } } });
  const discovery = (over = {}) => ({
    workspace: {
      organisation: "acme.example",
      teams: { admin: {}, product: {}, quiet: {}, empty: {}, design: {} },
      souls: { "souls/helper": { teams: ["product", "quiet"] }, "souls/coord": { teams: ["product"] }, "souls/lead": { teams: ["product", "admin"] }, "souls/plain": { teams: ["quiet"] }, "later/other": { teams: ["design"] } },
    },
    members: [{ key: "local/souls", confirmed: true, souls: [soul("helper"), soul("coord", true), soul("lead", true), soul("plain", false)] }, { key: "local/later", confirmed: false, reason: "not fetched" }],
    packageSouls: [],
    ...over,
  });
  assert.deepEqual(teamTopLevelThreadsOf(discovery(), "product"), ["coord", "lead"]);
  assert.deepEqual(teamTopLevelThreadsOf(discovery(), "quiet"), []);
  assert.deepEqual(teamTopLevelThreadsOf(discovery(), "empty"), [], "a team that offers no soul");
  assert.equal(teamTopLevelThreadsOf(discovery(), "design"), null, "a soul of the team was not read");
  assert.equal(teamTopLevelThreadsOf(discovery(), "admin"), null);
  assert.equal(teamTopLevelThreadsOf(discovery(), "elsewhere"), null, "a team the file does not list");
  assert.equal(teamTopLevelThreadsOf(discovery(), null), null);
  assert.equal(teamTopLevelThreadsOf(discovery({ workspace: { ...discovery().workspace, organisation: undefined } }), "product"), null, "no organisation");
  assert.equal(teamTopLevelThreadsOf(undefined, "product"), null);

  assert.deepEqual(recordedTeamTopLevelThreads({ teamTopLevelThreads: ["a"] }), ["a"]);
  assert.deepEqual(recordedTeamTopLevelThreads({ teamTopLevelThreads: [] }), []);
  for (const meta of [undefined, {}, { teamTopLevelThreads: "a" }, { teamTopLevelThreads: [1] }, { teamTopLevelThreads: [""] }, { teamTopLevelThreads: null }]) assert.equal(recordedTeamTopLevelThreads(meta), null, JSON.stringify(meta));
  assert.deepEqual(withTeamTopLevelThreads({ a: 1 }, ["x"]), { a: 1, teamTopLevelThreads: ["x"] });
  assert.deepEqual(withTeamTopLevelThreads({ a: 1, teamTopLevelThreads: ["x"] }, null), { a: 1 });
  assert.equal(sameTeamTopLevelThreads(null, undefined), true);
  assert.equal(sameTeamTopLevelThreads([], null), false);
  assert.equal(sameTeamTopLevelThreads(["a", "b"], ["a", "b"]), true);
});

<<<<<<< HEAD
=======

>>>>>>> origin/one-organisation
test("spawn records the tie, both forms; refuses each wrong use before anything is written; a preview records nothing; status says the record", (t) => {
  const fx = v2Deployment({ t, souls: { dev: {} } });
  const spawn = (...flags) => fx.cli(["spawn", "dev", "--no-launch", "--json", ...flags]).json();

  const opens = spawn("--name", "opens", "--for-thread", THREAD, "--thread-title", "  Fix\tthe   sidebar  ");
  assert.equal(opens.ok, true, JSON.stringify(opens));
  const opensRecord = { conversationId: THREAD, opensThread: true, title: "Fix the sidebar", doing: null, task: null };
  assert.deepEqual(metaOf(opens.result.home).forThread, opensRecord);
  const works = spawn("--name", "works", `--for-thread=${THREAD}`, "--doing", "Review of the fix", "--for-task", "task-d13-28");
  assert.equal(works.ok, true, JSON.stringify(works));
  const worksRecord = { conversationId: THREAD, opensThread: false, title: null, doing: "Review of the fix", task: "task-d13-28" };
  assert.deepEqual(metaOf(works.result.home).forThread, worksRecord);
  const doingOnly = spawn("--name", "doing-only", "--for-thread", THREAD, "--doing", "Tests");
  assert.equal(metaOf(doingOnly.result.home).forThread.task, null);
  const plain = spawn("--name", "plain");
  assert.equal(Object.hasOwn(metaOf(plain.result.home), "forThread"), false, "no key without --for-thread");

  const before = homesOf(fx, "dev");
  const refusals = [
    [["--thread-title", "x"], "--thread-title goes with --for-thread <conversation_id>"],
    [["--doing", "x", "--for-task", "t"], "--doing goes with --for-thread <conversation_id>"],
    [["--for-task", "t"], "--for-task goes with --for-thread <conversation_id>"],
    [["--for-thread", "  ", "--doing", "x"], "--for-thread needs a conversation id (a lowercase UUID)"],
    [["--for-thread", THREAD.toUpperCase(), "--doing", "x"], `--for-thread "${THREAD.toUpperCase()}" is not a conversation id: a lowercase UUID, 8-4-4-4-12 hexadecimal digits`],
    [["--for-thread", THREAD, "--thread-title", "a", "--doing", "b"], "--thread-title and --doing exclude each other: --thread-title when the agent opens its own thread under the thread, --doing when it works for the thread and opens none"],
    [["--for-thread", THREAD], "--for-thread needs --thread-title <title> (the agent opens its own thread under it) or --doing <what it does there> (it opens none)"],
    [["--for-thread", THREAD, "--thread-title", "a", "--for-task", "t"], "--for-task goes only with --doing: an agent that opens its own thread names its Task there"],
    [["--for-thread", THREAD, "--thread-title", "  "], "--thread-title needs a title"],
    [["--for-thread", THREAD, "--doing", "\t\n"], "--doing needs what the agent does there"],
    // An empty value is the flag parser's refusal, before these checks.
    [["--for-thread=", "--doing", "x"], "--for-thread= needs a value"],
    [["--for-thread", THREAD, "--doing", "x", "--for-task", "none"], `--for-task "none" is not a Task's slug: lowercase letters, digits and dashes, at most 64, not starting with a dash, and never "none"`],
  ];
  for (const [flags, message] of refusals) {
    const r = spawn("--name", "refused", ...flags);
    assert.equal(r.ok, false, flags.join(" "));
    assert.equal(r.error.code, "E_BAD_ARGS", flags.join(" "));
    assert.equal(r.error.message, message, flags.join(" "));
  }
  assert.deepEqual(homesOf(fx, "dev"), before, "a refusal wrote no home");

  const preview = fx.cli(["spawn", "dev", "--name", "previewed", "--preview", "--json", "--for-thread", THREAD, "--doing", "Previewed work"]);
  assert.equal(preview.json().ok, true, preview.stdout);
  assert.doesNotMatch(preview.stdout, new RegExp(THREAD), "the preview shows nothing of the tie");
  assert.deepEqual(homesOf(fx, "dev"), before, "a preview records nothing");
  const previewRefused = fx.cli(["spawn", "dev", "--preview", "--json", "--for-thread", THREAD]).json();
  assert.equal(previewRefused.error.code, "E_BAD_ARGS", "a preview checks the flags");

  // Every row has the key: the record, or null.
  const rows = Object.fromEntries(rowsOf(fx).map((row) => [row.instance, row]));
  assert.deepEqual(rows.opens.forThread, opensRecord);
  assert.deepEqual(rows.works.forThread, worksRecord);
  assert.equal(rows.plain.forThread, null);
  assert.ok(Object.hasOwn(rows.plain, "forThread"));
  // A record of any other shape reads null.
  const file = join(works.result.home, "instance.json");
  for (const bad of [{ ...worksRecord, task: "none" }, { ...worksRecord, extra: true }, { ...worksRecord, opensThread: true }, "thread", [worksRecord]]) {
    writeFileSync(file, JSON.stringify({ ...metaOf(works.result.home), forThread: bad }));
    assert.equal(rowOf(fx, "works").forThread, null, JSON.stringify(bad));
  }
  // The text roster does not change.
  const text = fx.cli(["status"]);
  assert.equal(text.status, 0, text.stderr);
  assert.doesNotMatch(text.stdout, new RegExp(`${THREAD}|Fix the sidebar|liveState|forThread`));
});

const LIVE = Object.freeze({ present: true, state: "unknown", running: true });

<<<<<<< HEAD
test("a spawn hook gets the tie as the record will hold it, and no hook an inherited one", (t) => {
  const probe = `import { existsSync, writeFileSync } from "node:fs";
const home = process.env.OATS_INSTANCE_HOME;
writeFileSync(home + "/tie-seen.json", JSON.stringify({ tie: process.env.OATS_FOR_THREAD ?? null, recorded: existsSync(home + "/instance.json") && JSON.parse((await import("node:fs")).readFileSync(home + "/instance.json", "utf8")).forThread !== undefined }));
console.log("{}");`;
  const fx = v2Deployment({ t, souls: { dev: { soul: { capabilities: { "acme.probe": { from: "here" } } } } },
    capabilities: { "acme.probe": { manifest: { hooks: { spawn: "hook.mjs" } }, files: { "hook.mjs": probe } } } });
  const seen = (name, flags, env) => {
    const answer = fx.cli(["spawn", "dev", "--no-launch", "--json", "--name", name, ...flags], { env }).json();
    assert.equal(answer.ok, true, JSON.stringify(answer));
    const { tie, recorded } = json(join(answer.result.home, "tie-seen.json"));
    assert.equal(recorded, false, "the record has no tie yet when the hooks run");
    return { tie: tie && JSON.parse(tie), meta: metaOf(answer.result.home) };
  };
  const tied = seen("tied", ["--for-thread", THREAD, "--doing", "Review of the fix", "--for-task", "task-1"]);
  assert.deepEqual(tied.tie, { conversationId: THREAD, opensThread: false, title: null, doing: "Review of the fix", task: "task-1" });
  assert.deepEqual(tied.meta.forThread, tied.tie);
  assert.equal(seen("untied", [], { OATS_FOR_THREAD: JSON.stringify(tied.tie) }).tie, null);
});

=======
>>>>>>> origin/one-organisation
test("live state: working, idle, stopped, failed and not known; a failed start's record goes with the next start; the tie survives a stop and a start", async (t) => {
  const fx = providerDeployment(t);
  const spawned = fx.cli(["spawn", "dev", "--name", "tied", "--backend", "fake", "--launch-config", "claude", "--for-thread", THREAD, "--doing", "The fix", "--json"]).json();
  assert.equal(spawned.ok, true, JSON.stringify(spawned));
  const home = spawned.result.home;
  const tie = { conversationId: THREAD, opensThread: false, title: null, doing: "The fix", task: null };
  assert.deepEqual(metaOf(home).forThread, tie);
  await fx.launch("other");
  const state = (name = "tied") => rowOf(fx, name).liveState;

  assert.equal(state(), "idle", "a session that is there, with no turn fact");
  fx.control({ tied: { inspect: { result: { ...LIVE, activity: "working" } } } });
  assert.equal(state(), "working");
  fx.control({ tied: { inspect: { result: { ...LIVE, running: null, activity: "idle" } } } });
  assert.equal(state(), "idle", "a session the provider says is there and idle, whatever its running");
  fx.control({ tied: { inspect: { error: { code: "E_BACKEND_NOT_READY", message: "down" } } } });
  const unknown = rowOf(fx, "tied");
  assert.deepEqual([unknown.running, unknown.liveState], [null, null], "not known: never stopped");
  fx.control({ tied: { inspect: { result: LOST } } });
  assert.equal(state(), "stopped", "a session that is gone");
  fx.control({});

  await fx.inEnv(() => stopInstanceSession(home, {}));
  assert.equal(state(), "stopped");
  assert.deepEqual(metaOf(home).forThread, tie, "kept across a stop");

  // A start that tries to launch and fails: the record, never in instance.json.
  const bytes = readFileSync(join(home, "instance.json"));
  fx.control({ launch: { error: { code: "E_BACKEND_NOT_READY", message: "down" } } });
  await assert.rejects(fx.inEnv(() => startInstanceSession(home, {})), (e) => e.code === "E_BACKEND_NOT_READY");
  assert.equal(readStartFailed(home)?.code, "E_BACKEND_NOT_READY");
  assert.ok(Number.isFinite(Date.parse(readStartFailed(home).at)));
  assert.deepEqual(readFileSync(join(home, "instance.json")), bytes, "instance.json is as it was");
  assert.equal(state(), "failed");
  fx.control({ launch: { exit: 9 } });
  await assert.rejects(fx.inEnv(() => startInstanceSession(home, {})), (e) => e.code === "E_SESSION_START_FAILED");
  assert.equal(readStartFailed(home)?.code, "E_SESSION_START_FAILED", "the last failure");
  assert.equal(state(), "failed");
  assert.equal(state("other"), "idle", "another home is not touched");

  // A start that succeeds removes it.
  fx.control({});
  await fx.inEnv(() => startInstanceSession(home, {}));
  assert.equal(existsSync(join(home, START_FAILED_FILE)), false);
  assert.equal(state(), "idle");
  assert.deepEqual(metaOf(home).forThread, tie, "kept across a start");

  // A refusal that tried nothing leaves the record as it is: a start of a running home.
  writeFileSync(join(home, START_FAILED_FILE), JSON.stringify({ at: new Date().toISOString(), code: "E_SESSION_START_FAILED" }));
  await assert.rejects(fx.inEnv(() => startInstanceSession(home, {})), (e) => e.code === "E_SESSION_RUNNING");
  assert.equal(readStartFailed(home)?.code, "E_SESSION_START_FAILED");
  assert.equal(state(), "idle", "a session that is there wins over a recorded failure");
  await fx.inEnv(() => stopInstanceSession(home, {}));
  assert.equal(state(), "failed");
  // A record that is not one reads as none.
  writeFileSync(join(home, START_FAILED_FILE), "not json");
  assert.equal(state(), "stopped");
  rmSync(join(home, START_FAILED_FILE));
});

test("live state of a home that never launched is stopped, and of a quarantined one failed; every row has the key", (t) => {
  const fx = v2Deployment({ t, souls: { dev: {} } });
  const a = fx.cli(["spawn", "dev", "--name", "quiet", "--no-launch", "--json"]).json();
  const b = fx.cli(["spawn", "dev", "--name", "stuck", "--no-launch", "--json"]).json();
  writeFileSync(join(b.result.home, ".oats-rollback-incomplete.json"), JSON.stringify({ reason: "spawn did not finish" }));
  const rows = Object.fromEntries(rowsOf(fx).map((row) => [row.instance, row]));
  assert.deepEqual([rows.quiet.running, rows.quiet.liveState], [false, "stopped"]);
  assert.ok(rows.stuck.rollbackIncomplete);
  assert.equal(rows.stuck.liveState, "failed");
  // An unreadable record: not known.
  writeFileSync(join(a.result.home, "instance.json"), "{");
  const unreadable = rowOf(fx, "quiet");
  assert.deepEqual([unreadable.running, unreadable.liveState, unreadable.forThread], [null, null, null]);
});

<<<<<<< HEAD
const CORE_PACKAGE = {
  "core-package/oats-package.json": { json: { package: "acme.core", version: "1.0.0", capabilities: ["capabilities/oats.core"] } },
  "core-package/capabilities/oats.core/oats.json": { json: { capability: "oats.core", ...briefingCore()["oats.core"].manifest, description: "Fixture core: the work briefing alone" } },
  ...Object.fromEntries(Object.entries(briefingCore()["oats.core"].files).map(([rel, text]) => ["core-package/capabilities/oats.core/" + rel, text])),
};

test("instance upgrade --members and its undo keep the tie as it is", async (t) => {
  const fx = v2Deployment({ t, souls: { dev: { soul: { work: "directory", capabilities: { "oats.core": { from: "package" } } } } }, files: CORE_PACKAGE });
  fx.commit({ "oats-workspace.yaml": { yaml: { schemaVersion: 2, name: "fixture", members: [fx.ref], defaults: { knowledge: "none", messaging: "none", tasks: "none" }, packages: { "acme.core": `git:${fx.key}@main` } } } });
  const commit = git(fx.member, "rev-parse", "HEAD");
  writeLock(fx.dep, { lockfileVersion: 3, packages: { "acme.core": { source: `git:${fx.key}@main`, url: fx.ref, path: "core-package", version: "1.0.0", commit, integrity: contentDigest(join(fx.member, "core-package")), capabilities: ["oats.core"] } } });
  const tie = { conversationId: THREAD, opensThread: true, title: "Sidebar count", doing: null, task: null };
  const { home } = await fx.spawn("dev", { name: "seat", noLaunch: true, forThread: tie });
  assert.deepEqual(metaOf(home).forThread, tie);
  await assert.rejects(fx.spawn("dev", { name: "bad", noLaunch: true, forThread: { ...tie, task: "t" } }), (e) => e.code === "E_BAD_ARGS");

  const upgrade = async (opts, key) => {
    const planned = await fx.inEnv(() => planUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, ...opts }));
    assert.equal(Object.hasOwn(planned, "forThread"), false, "never a change of the plan");
    const receipt = await fx.inEnv(() => applyUpgrade(fx.dep, fx.root, "seat", { remoteOptions: fx.remoteOptions, ...opts, planRevision: planned.planRevision, idempotencyKey: key }));
    assert.equal(receipt.status, "complete", key);
    return planned;
  };
  fx.commit({ "souls/dev/AGENTS.md": "# Dev, the body moved\n" });
  const moved = await upgrade({ members: true }, "members");
  assert.equal(moved.soul.moved, true);
  assert.deepEqual(metaOf(home).forThread, tie, "kept by --members");
  assert.equal(Object.hasOwn(moved, "teamTopLevelThreads"), false, "no organisation: nothing to record");
  assert.equal(Object.hasOwn(metaOf(home), "teamTopLevelThreads"), false);
  await upgrade({ undo: true }, "undo");
  assert.deepEqual(metaOf(home).forThread, tie, "kept by the undo");
  assert.deepEqual(rowOf(fx, "seat").forThread, tie);
=======
test("an organisation's spawn records the souls of its team that may hold top-level threads", (t) => {
  const fx = v2Deployment({ t });
  fx.env.OATS_PACKAGE_CATALOG = pairCatalog(fx.base);
  const dir = join(fx.base, "acme");
  mkdirSync(dir);
  const souls = repository(fx.base, "souls", {
    souls: ["helper"],
    files: { "souls/coord/soul.yaml": soulFile("coord", true), "souls/coord/AGENTS.md": "# coord\n", "souls/plain/soul.yaml": soulFile("plain", false), "souls/plain/AGENTS.md": "# plain\n", "souls/lead/soul.yaml": soulFile("lead"), "souls/lead/AGENTS.md": "# lead\n" },
  });
  const orgFile = (product) => writeFileSync(join(dir, "aweb-org.yaml"), `organization: acme.example\nrepositories: [${souls.ref}]\nteams:\n  admin: {}\n  product: { souls: [${product.join(", ")}] }\n  quiet: { souls: [helper, plain] }\n`);
  orgFile(["helper", "coord", "lead"]);
  const cli = (...args) => {
    const r = spawnSync(process.execPath, [CLI, ...args, "--json"], { cwd: dir, env: fx.env, encoding: "utf8" });
    return JSON.parse(r.stdout.trim().split("\n").pop());
  };
  const spawn = (soul, team, ...rest) => {
    const answer = cli("spawn", soul, "--team", team, "--no-launch", "--harness", "claude", ...rest);
    assert.equal(answer.ok, true, JSON.stringify(answer));
    return answer.result;
  };
  const product = spawn("helper", "product", "--for-thread", THREAD, "--thread-title", "Product work");
  assert.deepEqual(metaOf(product.home).teamTopLevelThreads, ["coord"]);
  assert.equal(metaOf(product.home).topLevelThreads, undefined, "helper's soul has no key");
  assert.deepEqual(metaOf(product.home).forThread, { conversationId: THREAD, opensThread: true, title: "Product work", doing: null, task: null });
  const quiet = spawn("plain", "quiet");
  assert.deepEqual(metaOf(quiet.home).teamTopLevelThreads, [], "a team with no soul that says true");
  assert.equal(metaOf(quiet.home).topLevelThreads, false);
  const statusRow = JSON.parse(spawnSync(process.execPath, [CLI, "status", "--json"], { cwd: dir, env: fx.env, encoding: "utf8" }).stdout).agents.flatMap((a) => a.instances).find((i) => i.home === product.home);
  assert.equal(Object.hasOwn(statusRow, "teamTopLevelThreads"), false, "not on a row");
>>>>>>> origin/one-organisation
});

// ------------------------------------------------------------------- an organisation's directory
const OATS_PACKAGE = fileURLToPath(new URL("../oats-package", import.meta.url));
/** A bare repository of souls (with no messaging), and `files` beside them. */
function repository(base, name, { souls = [], files = {} }) {
  const bare = join(base, "repos", `${name}.git`), seed = join(base, "seeds", name);
  mkdirSync(bare, { recursive: true }); mkdirSync(seed, { recursive: true });
  git(bare, "init", "-q", "--bare");
  git(seed, "init", "-q", "-b", "main");
  const write = (rel, text) => { mkdirSync(join(seed, rel, ".."), { recursive: true }); writeFileSync(join(seed, rel), text); };
  for (const soul of souls) {
    write(`souls/${soul}/soul.yaml`, `schemaVersion: 2\nname: ${soul}\ndescription: ${soul} in ${name}.\nwork: directory\nmessaging: none\n`);
    write(`souls/${soul}/AGENTS.md`, `# ${soul}\n`);
  }
  for (const [rel, text] of Object.entries(files)) write(rel, text);
  write("README.md", name);
  git(seed, "add", "-A"); git(seed, "commit", "-qm", "souls"); git(seed, "push", "-q", bare, "HEAD:main");
  git(bare, "symbolic-ref", "HEAD", "refs/heads/main");
  const commit = (more) => {
    for (const [rel, text] of Object.entries(more)) write(rel, text);
    git(seed, "add", "-A"); git(seed, "commit", "-qm", "more"); git(seed, "push", "-q", bare, "HEAD:main");
  };
  return { ref: pathToFileURL(bare).href, key: `local/${bare}`, commit };
}
/** A pair's package catalog: oats.framework, this checkout's own. */
function pairCatalog(base) {
  const bare = join(base, "aweb.git"), seed = join(base, "aweb"), file = join(base, "catalog.json");
  git(base, "init", "-q", "--bare", bare);
  git(base, "init", "-q", "-b", "main", seed);
  cpSync(OATS_PACKAGE, join(seed, "framework", "oats-package"), { recursive: true, verbatimSymlinks: true });
  git(seed, "add", "-A"); git(seed, "commit", "-qm", "pair"); git(seed, "push", "-q", bare, "HEAD:main");
  const commit = git(seed, "rev-parse", "HEAD");
  writeFileSync(file, JSON.stringify({ packages: { "oats.framework": { url: pathToFileURL(bare).href, ref: "framework/v1.32.0", path: "framework/oats-package", pair: { version: `1.32.0+${commit.slice(0, 12)}`, commit } } } }));
  return file;
}
const soulFile = (name, topLevel) => `schemaVersion: 2\nname: ${name}\ndescription: ${name}.\nwork: directory\nmessaging: none\n${topLevel === undefined ? "" : `threads: { topLevel: ${topLevel} }\n`}`;
<<<<<<< HEAD

test("an organisation's spawn records the souls of its team that may hold top-level threads; a refresh writes them again when they changed", (t) => {
  const fx = v2Deployment({ t });
  fx.env.OATS_PACKAGE_CATALOG = pairCatalog(fx.base);
  const dir = join(fx.base, "acme");
  mkdirSync(dir);
  const souls = repository(fx.base, "souls", {
    souls: ["helper"],
    files: { "souls/coord/soul.yaml": soulFile("coord", true), "souls/coord/AGENTS.md": "# coord\n", "souls/plain/soul.yaml": soulFile("plain", false), "souls/plain/AGENTS.md": "# plain\n", "souls/lead/soul.yaml": soulFile("lead"), "souls/lead/AGENTS.md": "# lead\n" },
  });
  const orgFile = (product) => writeFileSync(join(dir, "aweb-org.yaml"), `organization: acme.example\nrepositories: [${souls.ref}]\nteams:\n  admin: {}\n  product: { souls: [${product.join(", ")}] }\n  quiet: { souls: [helper, plain] }\n`);
  orgFile(["helper", "coord", "lead"]);
  const cli = (...args) => {
    const r = spawnSync(process.execPath, [CLI, ...args, "--json"], { cwd: dir, env: fx.env, encoding: "utf8" });
    return JSON.parse(r.stdout.trim().split("\n").pop());
  };
  const spawn = (soul, team, ...rest) => {
    const answer = cli("spawn", soul, "--team", team, "--no-launch", "--harness", "claude", ...rest);
    assert.equal(answer.ok, true, JSON.stringify(answer));
    return answer.result;
  };
  const product = spawn("helper", "product", "--for-thread", THREAD, "--thread-title", "Product work");
  assert.deepEqual(metaOf(product.home).teamTopLevelThreads, ["coord"]);
  assert.equal(metaOf(product.home).topLevelThreads, undefined, "helper's soul has no key");
  assert.deepEqual(metaOf(product.home).forThread, { conversationId: THREAD, opensThread: true, title: "Product work", doing: null, task: null });
  const quiet = spawn("plain", "quiet");
  assert.deepEqual(metaOf(quiet.home).teamTopLevelThreads, [], "a team with no soul that says true");
  assert.equal(metaOf(quiet.home).topLevelThreads, false);
  const statusRow = JSON.parse(spawnSync(process.execPath, [CLI, "status", "--json"], { cwd: dir, env: fx.env, encoding: "utf8" }).stdout).agents.flatMap((a) => a.instances).find((i) => i.home === product.home);
  assert.equal(Object.hasOwn(statusRow, "teamTopLevelThreads"), false, "not on a row");

  // Nothing changed: a refresh has nothing to write.
  const current = cli("instance", "upgrade", product.instance, "--members", "--plan");
  assert.equal(current.ok, true, JSON.stringify(current));
  assert.equal(Object.hasOwn(current.result, "teamTopLevelThreads"), false, "current");

  // A soul of the team that now says true: the record alone is a change.
  souls.commit({ "souls/lead/soul.yaml": soulFile("lead", true) });
  const planned = cli("instance", "upgrade", product.instance, "--members", "--plan");
  assert.equal(planned.ok, true, JSON.stringify(planned));
  assert.deepEqual(planned.result.teamTopLevelThreads, { from: ["coord"], to: ["coord", "lead"] });
  const text = spawnSync(process.execPath, [CLI, "instance", "upgrade", product.instance, "--members", "--plan"], { cwd: dir, env: fx.env, encoding: "utf8" });
  assert.match(text.stdout, /\n {2}team's top-level threads: coord → coord, lead\n/);
  const applied = cli("instance", "upgrade", product.instance, "--members", "--plan-revision", planned.result.planRevision, "--idempotency-key", "lead");
  assert.equal(applied.ok, true, JSON.stringify(applied));
  assert.deepEqual(metaOf(product.home).teamTopLevelThreads, ["coord", "lead"]);
  assert.deepEqual(metaOf(product.home).forThread.conversationId, THREAD, "the tie is kept");

  // The file no longer offers coord to the team.
  orgFile(["helper", "lead"]);
  const narrowed = cli("instance", "upgrade", product.instance, "--members", "--plan");
  assert.deepEqual(narrowed.result.teamTopLevelThreads, { from: ["coord", "lead"], to: ["lead"] });

  // A home whose record is gone gets it back.
  const file = join(quiet.home, "instance.json");
  const { teamTopLevelThreads: _dropped, ...rest } = metaOf(quiet.home);
  writeFileSync(file, JSON.stringify(rest, null, 2));
  const back = cli("instance", "upgrade", quiet.instance, "--members", "--plan");
  assert.deepEqual(back.result.teamTopLevelThreads, { from: null, to: [] });
});
=======
>>>>>>> origin/one-organisation

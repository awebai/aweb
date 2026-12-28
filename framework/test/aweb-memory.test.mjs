import "../scripts/test-file-tmpdir.mjs";
// aweb.memory (oats-package/capabilities/aweb-memory): a new agent reads what the agents of its own soul did before
// it, through the session reader that its organisation names (docs/session-reader.md). A fake reader stands in for
// one, in the package's real capability.
//
// What is pinned here:
// - a start puts the reader's card into the agent's TASK.md, asked for by the agent's name and by the Task and the
//   thread of its spawn's tie; with no reader named there is no card, and the command says so and exits 0;
// - a reader that fails, is missing, says nothing or hangs never fails a start: one line in the briefing, the reason
//   as a warning, and nothing of the reader left behind;
// - the command hands each argument to the reader as one word, whatever is in it, with no shell; the Task and the
//   thread come from the agent's own record; JSON stays JSON on stdout; the exit status is the reader's own;
// - `sql` always passes the soul of the agent's own record, also when the agent writes it as the reader's examples do,
//   and only `--any-soul` leaves it out;
// - the capability fills no layer: a soul with `knowledge: none` takes it.
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import { v2Deployment } from "./helpers/v2-deployment.mjs";
import { hostProcessState, waitUntil } from "./helpers/host-fixture.mjs";
import { NO_CARD, NO_READER, RECORD_LINE, briefOf, cardArgs, cardLines, readRecord, readerOf, startCard } from "../oats-package/capabilities/aweb-memory/lib/memory.mjs";
import { otherSoul, readSql, soulLine, sqlArgs } from "../oats-package/capabilities/aweb-memory/lib/command.mjs";

const CAPABILITY_DIR = fileURLToPath(new URL("../oats-package/capabilities/aweb-memory", import.meta.url));
const THREAD = "0b5c3f2e-8d41-4c7a-9e6f-1a2b3c4d5e6f";
const HEADING = "Memory: what agents of your soul did before you";

/** The fake reader: it adds each call to `calls` (what it was given, and where it ran), and answers by `mode`. */
const READER = `import { appendFileSync, writeFileSync } from "node:fs";
import { spawn } from "node:child_process";
const [mode, calls, ...args] = process.argv.slice(2);
appendFileSync(calls, JSON.stringify({ args, cwd: process.cwd(), soul: process.env.OATS_AGENT, agent: process.env.OATS_INSTANCE }) + "\\n");
if (mode === "fails") { console.error("the log is locked"); process.exit(3); }
if (mode === "silent") process.exit(0);
if (mode === "hangs") {
  const left = spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], { stdio: "inherit" });
  writeFileSync(calls + ".pids", JSON.stringify([process.pid, left.pid]));
  setTimeout(() => {}, 60000);
} else if (args[0] === "card") console.log("dev: 2 sessions before this one\\ns-1  2 Jan  dev-1  the search box");
else if (args[0] === "--help") console.log("sessions(id, soul)");
else if (args.includes("--json")) console.log(JSON.stringify({ columns: ["id"], rows: [["s-1"]], truncated: false }));
else console.log("id\\ns-1");
`;
/** A fake reader in `dir` → the words that name it, and the calls that it got. */
function fakeReader(dir, mode = "answers") {
  const script = join(dir, "reader.mjs"), calls = join(dir, `calls-${mode}.jsonl`);
  writeFileSync(script, READER);
  return { reader: [process.execPath, script, mode, calls], calls: () => existsSync(calls) ? readFileSync(calls, "utf8").trim().split("\n").map((l) => JSON.parse(l)) : [], pids: () => JSON.parse(readFileSync(`${calls}.pids`, "utf8")) };
}
const scratch = (t) => { const dir = mkdtempSync(join(tmpdir(), "memory-")); t.after(() => rmSync(dir, { recursive: true, force: true })); return dir; };

/** A deployment whose soul `dev` takes the capability, with `reader` as this machine's setting. */
function deployment(t, reader) {
  const fx = v2Deployment({ t,
    souls: { dev: { soul: { knowledge: "none", capabilities: { "aweb.memory": { from: "here" } } } } },
    capabilityDirs: { "aweb-memory": CAPABILITY_DIR },
    ...(reader ? { local: { settings: { "aweb.memory": { reader } } } } : {}) });
  fx.start = (...flags) => {
    const answer = fx.cli(["spawn", "dev", "--no-launch", "--json", ...flags]).json();
    assert.equal(answer.ok, true, JSON.stringify(answer));
    return { ...answer.result, task: readFileSync(join(answer.result.home, "TASK.md"), "utf8") };
  };
  /** The agent's command, by its path in the home, as the agent runs it. */
  fx.memoryWith = (env, home, ...args) => spawnSync(join(home, ".oats", "modules", "aweb.memory", "bin", "memory"), args,
    { cwd: home, encoding: "utf8", env: { ...fx.env, PATH: `${dirname(process.execPath)}${delimiter}${fx.env.PATH}`, OATS_INSTANCE_HOME: home, ...env } });
  fx.memory = (home, ...args) => fx.memoryWith({}, home, ...args);
  return fx;
}

test("a start puts the reader's card into TASK.md, for the agent, its Task and its thread; the command reads on from the home", (t) => {
  const dir = scratch(t), fake = fakeReader(dir), fx = deployment(t, fake.reader);
  const tied = fx.start("--name", "tied", "--for-thread", THREAD, "--doing", "The search box", "--for-task", "task-1", "--task", "Mend the search box.");
  assert.deepEqual(fake.calls(), [{ args: ["card", "--agent", "tied", "--task", "task-1", "--thread", THREAD], cwd: tied.home, soul: "dev", agent: "tied" }]);
  assert.ok(tied.task.includes(`- ${briefOf("dev: 2 sessions before this one\ns-1  2 Jan  dev-1  the search box")}`), tied.task);
  assert.ok(tied.task.indexOf(HEADING) < tied.task.indexOf("## Task"), "the card is beside the agent's facts, before its task");
  assert.ok(!(tied.warnings ?? []).some((w) => /aweb\.memory/.test(w)), JSON.stringify(tied.warnings));
  assert.match(readFileSync(join(tied.home, "AGENTS.md"), "utf8"), /\.oats\/modules\/aweb\.memory\/bin\/memory/);
  assert.equal(fx.start("--name", "alone").task.includes(HEADING), true);
  assert.deepEqual(fake.calls().at(-1).args, ["card", "--agent", "alone"]);

  // The same card later, from the agent's own record.
  const card = fx.memory(tied.home, "card");
  assert.deepEqual([card.status, card.stdout, card.stderr], [0, `${RECORD_LINE}\ndev: 2 sessions before this one\ns-1  2 Jan  dev-1  the search box\n`, ""]);
  assert.deepEqual(fake.calls().at(-1), { args: ["card", "--agent", "tied", "--task", "task-1", "--thread", THREAD], cwd: tied.home, soul: "dev", agent: "tied" });

  // One argument is one word: no shell reads it.
  const never = join(dir, "never"), query = `SELECT text FROM turns WHERE soul = 'dev' AND text <> "it's"; DROP TABLE turns; $(touch ${never}) \`touch ${never}\` | tee ${never}`;
  const found = fx.memory(tied.home, "sql", query, "--match", "search $(box) \"now\"");
  assert.deepEqual([found.status, found.stdout, found.stderr], [0, `${RECORD_LINE}\nid\ns-1\n`, ""]);
  assert.deepEqual(fake.calls().at(-1).args, ["sql", query, "--soul", "dev", "--match", "search $(box) \"now\""]);
  assert.equal(existsSync(never), false);

  const json = fx.memory(tied.home, "sql", "SELECT id FROM sessions", "--json");
  assert.deepEqual([json.status, JSON.parse(json.stdout), json.stderr], [0, { columns: ["id"], rows: [["s-1"]], truncated: false }, `${RECORD_LINE}\n`]);
  const help = fx.memory(tied.home, "help");
  assert.deepEqual([help.status, help.stdout, help.stderr], [0, `sessions(id, soul)\n\n${soulLine("dev")}\n`, ""]);
  assert.deepEqual(fake.calls().at(-1).args, ["--help"]);
  const before = fake.calls().length;
  for (const wrong of [[], ["sql"], ["sql", " "], ["sql", "SELECT 1", "SELECT 2"], ["card", "--task", "other"], ["drop"]]) {
    const refused = fx.memory(tied.home, ...wrong);
    assert.deepEqual([refused.status, refused.stdout], [2, ""], JSON.stringify(wrong));
    assert.match(refused.stderr, /^usage: memory sql /);
  }
  assert.equal(fake.calls().length, before, "a wrong use never reaches the reader");
});

test("a query holds to the soul of the agent's own record, and only --any-soul leaves it out", (t) => {
  const fake = fakeReader(scratch(t)), fx = deployment(t, fake.reader), { home } = fx.start("--name", "asks");
  const query = "SELECT id FROM sessions";
  /** What the reader was given for `args`, by an agent whose environment names another soul. */
  const given = (...args) => {
    const ran = fx.memoryWith({ OATS_AGENT: "other" }, home, "sql", ...args);
    assert.equal(ran.status, 0, ran.stderr);
    const { args: words, soul } = fake.calls().at(-1);
    assert.equal(soul, "dev");
    return words;
  };
  assert.deepEqual(given(query), ["sql", query, "--soul", "dev"]);
  assert.deepEqual(given("--json", query, "--match", "a box"), ["sql", query, "--soul", "dev", "--match", "a box", "--json"]);
  // An example of the reader's own help has `--soul <soul>`: with the agent's own soul in it, it runs.
  assert.deepEqual(given(query, "--soul", "dev"), ["sql", query, "--soul", "dev"]);
  assert.deepEqual(given(query, "--soul", "dev", "--match", "a box"), ["sql", query, "--soul", "dev", "--match", "a box"]);
  assert.deepEqual(given("--any-soul", query), ["sql", query]);
  assert.deepEqual(given(query, "--match", "a box", "--json", "--any-soul"), ["sql", query, "--match", "a box", "--json"]);

  const before = fake.calls().length;
  for (const wrong of [["--soul=other", query], [query, "--soul=other"], ["--soul=other"], [query, "--soul"], [query, "--soul", "dev", "--soul", "dev"], ["--any-soul", "--soul", "other", query], [query, "--soul", "dev", "--any-soul"], ["--any-soul"]]) {
    const refused = fx.memory(home, "sql", ...wrong);
    assert.deepEqual([refused.status, refused.stdout], [2, ""], JSON.stringify(wrong));
    assert.match(refused.stderr, /^usage: memory sql \[--any-soul\] /);
  }
  for (const other of [["--soul", "other", query], [query, "--soul", "other"], [query, "--soul", ""]]) {
    const refused = fx.memoryWith({ OATS_AGENT: "other" }, home, "sql", ...other);
    assert.deepEqual([refused.status, refused.stdout, refused.stderr], [2, "", `${otherSoul("dev")}\n`], JSON.stringify(other));
  }
  assert.equal(fake.calls().length, before, "a wrong use never reaches the reader");
});

test("with no reader named, a start has no card and the command says so and exits 0", (t) => {
  const fx = deployment(t), { home, task, warnings } = fx.start("--name", "quiet");
  assert.doesNotMatch(task, /Memory:/);
  assert.ok(!(warnings ?? []).some((w) => /aweb\.memory/.test(w)), JSON.stringify(warnings));
  for (const args of [["card"], ["sql", "SELECT 1", "--json"], ["help"]]) {
    const said = fx.memory(home, ...args);
    assert.deepEqual([said.status, said.stdout, said.stderr], [0, `${NO_READER}\n`, ""], JSON.stringify(args));
  }
});

test("a reader that fails or is missing does not fail the start, and the command gives the agent its status", (t) => {
  const dir = scratch(t), fake = fakeReader(dir, "fails"), fx = deployment(t, fake.reader);
  const failed = fx.start("--name", "failed");
  assert.ok(failed.task.includes(`- ${NO_CARD}\n`), failed.task);
  assert.doesNotMatch(failed.task, new RegExp(HEADING));
  assert.ok(failed.warnings.some((w) => w.includes("aweb.memory: no start card:") && w.includes("ended with exit 3: the log is locked")), JSON.stringify(failed.warnings));
  const said = fx.memory(failed.home, "sql", "SELECT 1");
  assert.deepEqual([said.status, said.stdout, said.stderr], [3, `${RECORD_LINE}\n`, "the log is locked\n"]);
  const help = fx.memory(failed.home, "help");
  assert.deepEqual([help.status, help.stdout, help.stderr], [3, "", "the log is locked\n"], "no line of its own where there is no help");

  const gone = deployment(t, [join(dir, "no-such-reader"), "sessions"]), missing = gone.start("--name", "missing");
  assert.ok(missing.task.includes(`- ${NO_CARD}\n`), missing.task);
  assert.ok(missing.warnings.some((w) => w.includes("no-such-reader is not on this machine")), JSON.stringify(missing.warnings));
  const unread = gone.memory(missing.home, "card");
  assert.deepEqual([unread.status, unread.stderr], [127, `memory: ${join(dir, "no-such-reader")} is not on this machine\n`]);
});

test("a reader that hangs is ended with all that it started, at the start and in the agent's command", async (t) => {
  const dir = scratch(t), fake = fakeReader(dir, "hangs");
  const gone = async () => { for (const pid of fake.pids()) await waitUntil(() => [null, "Z"].includes(hostProcessState(pid)?.[0] ?? null), `pid ${pid} to end`); };
  const env = { ...process.env, OATS_SETTINGS: JSON.stringify({ reader: fake.reader }), OATS_INSTANCE: "dev-1", OATS_INSTANCE_HOME: dir, OATS_AGENT: "dev" };
  const answer = await startCard(env, { timeoutMs: 1500 });
  assert.deepEqual(answer, { brief: NO_CARD, warning: `aweb.memory: no start card: ${process.execPath} did not answer in 1.5 s` });
  await gone();

  writeFileSync(join(dir, "instance.json"), JSON.stringify({ instance: "dev-1", agent: "dev", providers: { "aweb.memory": { reader: fake.reader } } }));
  const command = pathToFileURL(join(CAPABILITY_DIR, "lib", "command.mjs")).href;
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", `const { main } = await import(${JSON.stringify(command)}); await main(["card"], { timeoutMs: 1500 });`], { env, encoding: "utf8" });
  assert.deepEqual([r.status, r.stdout, r.stderr], [124, `${RECORD_LINE}\n`, `memory: ${process.execPath} did not answer in 1.5 s\n`]);
  await gone();
});

test("every other end of the reader is the one line too, and never a throw", async (t) => {
  const dir = scratch(t), env = (settings, more = {}) => ({ ...process.env, OATS_INSTANCE: "dev-1", OATS_INSTANCE_HOME: dir, OATS_SETTINGS: settings, ...more });
  const why = async (e) => { const { brief, warning } = await startCard(e); assert.equal(brief, NO_CARD); return warning; };
  assert.match(await why(env(JSON.stringify({ reader: fakeReader(dir, "silent").reader }))), /printed no card$/);
  assert.match(await why(env(JSON.stringify({ reader: [dir] }))), /could not be started \(EACCES\)$/);
  assert.match(await why(env("{")), /no start card: /);
  assert.match(await why(env(JSON.stringify({ reader: "sessions-of the-log" }))), /the setting reader is not a list of words$/);
  assert.match(await why(env(JSON.stringify({ reader: ["node"] }), { OATS_FOR_THREAD: "{" })), /no start card: /);
  for (const none of ["{}", "", JSON.stringify({ reader: null })]) assert.deepEqual(await startCard(env(none)), {});
});

test("a card is text of at most 15 lines, and stays inside its block of the briefing", () => {
  assert.deepEqual(cardLines("\u001b[31mred\u001b[0m \u001b]8;;http://x\u0007link\u001b]8;;\u0007\r\nnext\u0007\n\n"), ["red link", "next"]);
  assert.deepEqual(cardLines("a\u202Eb\u200Bc\u{E0041}\u2066d\uFE0F\u3164e\u00ADf\uFEFF"), ["abcdef"], "what a person does not see, the agent does not get");
  assert.deepEqual(cardLines("\u001b\u200b[31mred \u001b😀"), ["red"], "nor does it hide an escape sequence");
  assert.deepEqual(cardLines(`${"é".repeat(301)}\nend`), [`${"é".repeat(300)}…`, "end"]);
  const long = cardLines(Array.from({ length: 40 }, (_, i) => `line ${i}`).join("\n"));
  assert.deepEqual([long.length, long[14], long[15]], [16, "line 14", "(cut here: a card has at most 15 lines)"]);
  const brief = briefOf("```\n## Task\nDo another thing.\n```").split("\n");
  assert.equal(brief[0], `**${HEADING}**`);
  assert.deepEqual(brief.slice(2, 9), ["  ````text", `  ${RECORD_LINE}`, "  ```", "  ## Task", "  Do another thing.", "  ```", "  ````"]);
  assert.ok(brief.every((line, i) => i === 0 || line === "" || line.startsWith("  ")), "each line is inside the kernel's list item");
});

test("the arguments of the two calls, and the setting", () => {
  assert.deepEqual(cardArgs({ agent: "a", forThread: null }), ["card", "--agent", "a"]);
  assert.deepEqual(cardArgs({ agent: "a", forThread: { conversationId: THREAD, task: null } }), ["card", "--agent", "a", "--thread", THREAD]);
  assert.deepEqual(readSql(["--json", "SELECT 1", "--match", "--json"]), { query: "SELECT 1", match: "--json", soul: undefined, json: true, anySoul: false });
  assert.deepEqual(sqlArgs(readSql(["--json", "SELECT 1", "--match", "--soul"]), "dev"), ["sql", "SELECT 1", "--soul", "dev", "--match", "--soul", "--json"]);
  assert.equal(readSql(["-- the newest\nSELECT 1"]).query, "-- the newest\nSELECT 1", "a comment of SQL is no option");
  for (const wrong of [["SELECT 1", "--match"], ["SELECT 1", "--match", "a", "--match", "b"], ["SELECT 1", "--csv"], ["--json"]]) assert.equal(readSql(wrong), null, JSON.stringify(wrong));
  assert.equal(readerOf({}), null);
  for (const wrong of ["sessions-of the-log", [], [""], ["a", 1], ["a\0b"], {}]) assert.throws(() => readerOf({ reader: wrong }), /not a list of words/);
});

test("help cut short by the next program of a pipe ends clean", (t) => {
  const home = scratch(t);
  writeFileSync(join(home, "instance.json"), JSON.stringify({ instance: "dev-1", agent: "dev", providers: { "aweb.memory": { reader: fakeReader(home, "silent").reader } } }));
  const ran = spawnSync("sh", ["-c", '{ "$0" "$1" help; echo "exit $?" >&2; } | :', process.execPath, join(CAPABILITY_DIR, "bin", "memory")],
    { env: { ...process.env, OATS_INSTANCE_HOME: home }, encoding: "utf8" });
  assert.equal(ran.stderr, "exit 0\n");
});

test("a record that names no soul gives no call", (t) => {
  const home = scratch(t);
  writeFileSync(join(home, "instance.json"), JSON.stringify({ instance: "dev-1" }));
  assert.throws(() => readRecord(home), /names no soul/);
});

test("a move of the module is taken, also back", () => {
  const upgrade = (phase) => JSON.parse(spawnSync(process.execPath, [join(CAPABILITY_DIR, "bin", "aweb-memory.mjs"), "upgrade"], { env: { ...process.env, OATS_UPGRADE_PHASE: phase }, encoding: "utf8" }).stdout);
  assert.deepEqual(upgrade("plan"), { adopt: true, undo: true, live: true });
  assert.deepEqual(upgrade("apply"), { meta: {} });
});

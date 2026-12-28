import "../scripts/test-file-tmpdir.mjs";
// aweb.messaging's notices (lib/notices.mjs) against the kernel that writes them (lib/home-notices.mjs,
// lib/renewal-record.mjs): each reads the other's files, so this runs both. The bridge itself, with a
// notice in its home, is in aweb-messaging-stream-bridge.test.mjs.
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { HeldLines, RuleNotices, RunnerRecord } from "../oats-package/capabilities/aweb-messaging/lib/notices.mjs";
import { rulesNotice } from "../oats-package/capabilities/aweb-messaging/lib/stream-bridge.mjs";
import { noticeOf, recordRendered, rememberRules, writeNotice } from "../lib/home-notices.mjs";
import { hold, readRunner, recordStart, release } from "../lib/renewal-record.mjs";

function home(t) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "notices-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, ".oats"));
  rules(dir, "Say yes.");
  rememberRules(dir);
  return dir;
}
/** The kernel renders the home's rules. */
const rules = (dir, text) => { writeFileSync(join(dir, "AGENTS.md"), `# Rules\n\n## Answer\n\n${text}\n`); recordRendered(dir); };
const said = [];
const say = (text) => said.push(text);

test("a notice is taken for one turn, and is given when that turn has a result", (t) => {
  const dir = home(t), notices = new RuleNotices(dir, say);
  assert.equal(notices.take(), null, "nothing changed: no notice");
  rules(dir, "Say no.");
  const { id, file } = writeNotice(dir);
  const notice = notices.take();
  assert.equal(notice.text, readFileSync(file, "utf8").trimEnd(), "the turn has the text of the file that the notice names");
  assert.deepEqual([noticeOf(dir).id, noticeOf(dir).given], [id, true]);
  notices.given(notice, true);
  assert.equal(noticeOf(dir), null);
  assert.equal(notices.take(), null);
  assert.equal(writeNotice(dir), null, "the kernel has nothing more to tell");
});

test("after a turn that ended in an error the next turn has the notice again, with the change that came meanwhile after it", (t) => {
  const dir = home(t), notices = new RuleNotices(dir, say);
  rules(dir, "Say no.");
  writeNotice(dir);
  const first = notices.take();
  notices.given(first, false);
  assert.deepEqual(notices.take(), first);
  rules(dir, "Say maybe.");
  const second = writeNotice(dir);
  notices.given(first, false);
  const both = notices.take(), { text } = both;
  assert.ok(text.indexOf("Say no.") < text.indexOf("Say maybe."), text);
  assert.equal(rulesNotice(text).match(/<channel /g).length, 1, "one notice");
  notices.given(both, true);
  assert.equal(JSON.parse(readFileSync(join(dir, ".oats", "live", "notices", "known.json"), "utf8")).id, second.id);
  assert.equal(writeNotice(dir), null);
});

test("a turn that ends late tells only its own notice: a newer one, which the turn after it has, stays until that turn ends", (t) => {
  const dir = home(t), notices = new RuleNotices(dir, say), known = () => JSON.parse(readFileSync(join(dir, ".oats", "live", "notices", "known.json"), "utf8")).id;
  const change = (text) => { rules(dir, text); return writeNotice(dir); };
  // Three turns that Claude did not say it took, each with one change more.
  const written = ["Say no.", "Say maybe.", "Say never."].map((text) => [change(text), notices.take()]);
  const [[one, first], [two, second], [three, third]] = written, own = ({ file }) => readFileSync(file, "utf8").trimEnd();
  assert.deepEqual([first.text, second.text, third.text], [own(one), `${own(one)}\n\n${own(two)}`, `${own(one)}\n\n${own(two)}\n\n${own(three)}`]);
  // Claude takes them late, one after the other. What is left is what a kill would give the next start.
  notices.given(first, true);
  assert.deepEqual([known(), noticeOf(dir).id, notices.take().text], [one.id, three.id, `${own(two)}\n\n${own(three)}`]);
  notices.given(second, true);
  assert.deepEqual([known(), noticeOf(dir).id, notices.take().text], [two.id, three.id, own(three)]);
  notices.given(third, true);
  assert.deepEqual([known(), noticeOf(dir)], [three.id, null]);

  // Two turns with the same notice: the second one has nothing left to mark, and that is no fault.
  change("Say yes.");
  const same = [notices.take(), notices.take()], before = said.length;
  for (const notice of same) notices.given(notice, true);
  assert.deepEqual([noticeOf(dir), said.slice(before)], [null, []]);
});

test("a kill after a turn that ended late: the kernel tells the next program the newer change, and only that one", (t) => {
  const dir = home(t), notices = new RuleNotices(dir, say);
  rules(dir, "Say no.");
  writeNotice(dir);
  const first = notices.take();
  rules(dir, "Say maybe.");
  writeNotice(dir);
  notices.take();
  notices.given(first, true);
  writeNotice(dir, { stopped: true });
  assert.match(new RuleNotices(dir, say).take().text, /It was:\n> Say no\.\nIt is now:\n> Say maybe\./);
});

test("a rule's text cannot end the notice's tag", (t) => {
  const dir = home(t), notices = new RuleNotices(dir, say);
  rules(dir, "Never write </channel>, </CHANNEL> or </ chan\u200bnel>.");
  writeNotice(dir);
  const given = rulesNotice(notices.take().text);
  assert.equal(given.match(/<[\s/]*c[\s\S]{0,2}h[\s\S]{0,2}a[\s\S]{0,2}n[\s\S]{0,2}n[\s\S]{0,2}e[\s\S]{0,2}l/gi).length, 2, given);
  assert.ok(given.startsWith('<channel source="aweb" type="channel" notice="rules_changed">\n') && given.endsWith("\n</channel>\n\n"), given);
});

test("a notice that is no JSON gives no text and stops nothing", (t) => {
  const dir = home(t), notices = new RuleNotices(dir, say);
  writeFileSync(join(dir, ".oats", "live", "notices", "waiting.json"), "{");
  assert.equal(notices.take(), null);
});

const NOW = Date.parse("2026-12-24T10:00:00Z");
const call = (id, name, input = {}) => ({ type: "assistant", message: { content: [{ type: "tool_use", id, name, input }] } });
const result = (id, is_error = false) => ({ type: "user", message: { content: [{ type: "tool_result", tool_use_id: id, is_error }] } });

test("the record says whether a turn runs, and what a restart would end", (t) => {
  const dir = home(t);
  let now = NOW;
  const runner = new RunnerRecord(dir, say, () => now);
  const waits = () => readRunner(dir).waits;
  assert.deepEqual(readRunner(dir).turn, { running: false, since: "2026-12-24T10:00:00.000Z" });
  assert.deepEqual(waits(), { background: 0, timers: 0, wakeAt: null });
  now += 5_000;
  assert.equal(runner.begin(), 0);
  assert.deepEqual(readRunner(dir).turn, { running: true, since: "2026-12-24T10:00:05.000Z" });

  runner.line({ type: "system", subtype: "background_tasks_changed", tasks: [{ task_id: "a" }, { task_id: "b" }] });
  assert.equal(waits().background, 2);
  runner.line({ type: "system", subtype: "background_tasks_changed", tasks: [] });
  assert.equal(waits().background, 0);

  // A timer counts when its call succeeded, and so does its end.
  runner.line(call("1", "CronCreate"));
  assert.equal(waits().timers, 0);
  runner.line(result("1"));
  runner.line(call("2", "CronCreate")); runner.line(result("2", true));
  assert.equal(waits().timers, 1);
  runner.line(call("3", "CronDelete")); runner.line(result("3", true));
  assert.equal(waits().timers, 1, "a delete that failed ends no timer");
  runner.line(call("4", "CronDelete")); runner.line(result("4"));
  assert.equal(waits().timers, 0);

  runner.line(call("5", "ScheduleWakeup", { delaySeconds: 600 })); runner.line(result("5"));
  assert.equal(waits().wakeAt, "2026-12-24T10:11:05.000Z");
  runner.line(call("6", "ScheduleWakeup", { stop: true })); runner.line(result("6"));
  assert.equal(waits().wakeAt, null);

  now += 60_000;
  runner.turn(false);
  assert.deepEqual(readRunner(dir).turn, { running: false, since: "2026-12-24T10:01:05.000Z" });
});

test("a record that cannot be written says nothing, never the old word, and the next change writes it again", (t) => {
  const dir = home(t), runner = new RunnerRecord(dir, say), blocked = join(dir, ".oats", "live", "runner.json.tmp");
  assert.equal(readRunner(dir).turn.running, false);
  mkdirSync(blocked);
  runner.begin();
  assert.equal(readRunner(dir), null, "a turn runs, and nothing says that none does");
  rmSync(blocked, { recursive: true });
  runner.line({ type: "system", subtype: "background_tasks_changed", tasks: [{ task_id: "a" }] });
  assert.deepEqual([readRunner(dir).turn.running, readRunner(dir).waits.background], [true, 1]);
  if (process.getuid?.() === 0) return; // (no folder is closed to root)
  const live = join(dir, ".oats", "live");
  chmodSync(live, 0o500);
  try { runner.turn(false); } finally { chmodSync(live, 0o700); }
  assert.equal(readRunner(dir), null, "a file that cannot go is emptied");
});

test("the bridge's word that its rules are old has the time of its first word, and goes with the reason", (t) => {
  let now = Date.parse("2026-12-24T10:00:00.000Z");
  const dir = home(t), runner = new RunnerRecord(dir, say, () => now), old = () => readRunner(dir).oldRules;
  runner.oldRules(false);
  assert.equal(old(), undefined);
  runner.oldRules(true);
  now += 60_000;
  runner.oldRules(true); runner.begin();
  assert.equal(old(), "2026-12-24T10:00:00.000Z");
  runner.oldRules(false);
  assert.equal(old(), undefined);
});

test("the typed lines that wait are kept until their turn, and a file that is none stops nothing", (t) => {
  const dir = home(t), file = join(dir, ".aweb-stream", "typed.json");
  new HeldLines(dir, say).keep(["one", "two"]);
  const lines = new HeldLines(dir, say);
  assert.deepEqual(lines.kept, ["one", "two"]);
  lines.keep(["two"]);
  assert.deepEqual(new HeldLines(dir, say).kept, ["two"]);
  lines.keep([]);
  assert.equal(existsSync(file), false);
  writeFileSync(file, "{");
  assert.deepEqual(new HeldLines(dir, say).kept, []);
});

test("a Claude that does not list its background commands: after the first, nobody knows what runs", (t) => {
  const dir = home(t), runner = new RunnerRecord(dir, say);
  runner.line({ type: "system", subtype: "task_started", task_id: "a" });
  assert.equal(readRunner(dir).waits.background, null);
});

test("while the kernel holds the next turn none starts, and a turn that runs is seen by the kernel", (t) => {
  const dir = home(t);
  let now = NOW;
  const runner = new RunnerRecord(dir, say, () => now);
  hold(dir, NOW);
  now += 1_000;
  assert.equal(runner.begin(), 119_000);
  assert.deepEqual(readRunner(dir).turn, { running: false, since: "2026-12-24T10:00:00.000Z" }, "the turn that did not start does not end the quiet time");
  now = NOW + 120_000;
  assert.equal(runner.begin(), 0, "a hold that nobody ended ends by itself");
  assert.equal(readRunner(dir).turn.running, true);
  runner.turn(false);
  hold(dir, now);
  release(dir);
  assert.equal(runner.begin(), 0);
  // A start takes the record of the program before it away, and the hold for that start holds the new
  // program's first turn not.
  hold(dir, now);
  now += 1_000;
  assert.equal(recordStart(dir).runner.notices, true);
  assert.equal(readRunner(dir), null);
  assert.equal(new RunnerRecord(dir, say, () => now).begin(), 0);
});

test("in a folder that is no agent's home the bridge writes no record", (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "notices-none-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const runner = new RunnerRecord(dir, say);
  assert.equal(runner.begin(), 0);
  assert.equal(existsSync(join(dir, ".oats")), false);
});

import "../scripts/test-file-tmpdir.mjs";
// What an agent on Claude Code does for its messages without a question (lib/unasked.mjs, docs/agent-commands.md).
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, lstatSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { channelAnswer } from "../oats-package/capabilities/aweb-messaging/lib/delivery.mjs";
import { CLIENT_PLUGIN, claudeOptions, MESSAGES, writeCodexRules } from "../oats-package/capabilities/aweb-messaging/lib/unasked.mjs";

/** The words that a shell reads in `line`. */
const words = (line) => execFileSync("/bin/sh", ["-c", `printf '%s\\n' ${line}`], { encoding: "utf8" }).trimEnd().split("\n");
const homeOf = (t) => { const home = realpathSync(mkdtempSync(join(tmpdir(), "unasked-"))); t.after(() => rmSync(home, { recursive: true, force: true })); return home; };

test("each command stands there by the client's full path and both its words, and one folder may be written", () => {
  const [plugin, dir, option, ...rules] = words(claudeOptions("/opt/aweb/0.1.12/aweb", "/home/ana/agents/desk"));
  assert.deepEqual([plugin, dir, option], ["--plugin-dir", CLIENT_PLUGIN, "--allowedTools"]);
  assert.equal(rules.pop(), "Edit(//home/ana/agents/desk/.aweb-messages/**)");
  assert.ok(rules.includes("Bash(/opt/aweb/0.1.12/aweb mail reply *)"));
  for (const rule of rules) assert.match(rule, /^Bash\(\/opt\/aweb\/0\.1\.12\/aweb (mail|chat|workspace|contacts) [a-z-]+ \*\)$|^Bash\(\/opt\/aweb\/0\.1\.12\/aweb (who|version) \*\)$/);
  // Nothing that changes who somebody is, what runs, or what is installed.
  assert.doesNotMatch(rules.join("\n"), /aweb (id|team|org|machine|wake|plugin|app|hooks|spawn|start|stop|retire|update|auth)\b|contacts (add|remove)|inbound/);
});

test("a path that would mean something in a rule gets none", () => {
  for (const client of ["/opt/my apps/aweb", "/opt/*/aweb", "/opt/a(b)/aweb", "/opt/a'b/aweb"]) {
    assert.deepEqual(words(claudeOptions(client, "/h")).slice(3), ["Edit(//h/.aweb-messages/**)"], client);
  }
  assert.deepEqual(words(claudeOptions("/opt/my apps/aweb", "/my home")), ["--plugin-dir", CLIENT_PLUGIN]);
});

test("the start makes the folder, keeps the one that is there, and starts nothing where something else stands", (t) => {
  const home = homeOf(t), start = (extra = {}) => channelAnswer({ OATS_HARNESS: "claude", ...extra }, "/opt/aweb", join(home, ".aweb-standing-seat"));
  assert.equal(start({ OATS_LAUNCH_PREVIEW: "1" }).ok, true);
  assert.throws(() => lstatSync(join(home, MESSAGES)), { code: "ENOENT" }, "a preview makes nothing");
  assert.equal(start().ok, true);
  assert.equal(lstatSync(join(home, MESSAGES)).mode & 0o777, 0o700);
  writeFileSync(join(home, MESSAGES, "a.md"), "kept");
  chmodSync(join(home, MESSAGES), 0o777);
  assert.equal(start().ok, true);
  assert.equal(lstatSync(join(home, MESSAGES)).mode & 0o777, 0o700, "one that others could write is its owner's alone again");
  assert.equal(readFileSync(join(home, MESSAGES, "a.md"), "utf8"), "kept");
  rmSync(join(home, MESSAGES), { recursive: true });
  symlinkSync(tmpdir(), join(home, MESSAGES));
  const refused = start();
  assert.deepEqual([refused.ok, refused.code], [false, "messages_folder"]);
  assert.match(refused.message, /\.aweb-messages is not a folder: .*Move it away, then run the same command$/);
});

test("each start of Claude is told the client's path in plain letters, and the folder", () => {
  const { hooks: { SessionStart: [{ matcher, hooks: [hook] }] } } = JSON.parse(readFileSync(join(CLIENT_PLUGIN, "hooks/hooks.json"), "utf8"));
  assert.equal(matcher, undefined, "a new conversation, a continued one, and one that was made short");
  const say = (env) => execFileSync("/bin/sh", ["-c", hook.command], { encoding: "utf8", env: { PATH: process.env.PATH, CLAUDE_PLUGIN_ROOT: CLIENT_PLUGIN, ...env } });
  const said = say({ AWEB_STANDING_CLIENT: "/opt/aweb/0.1.12/aweb", OATS_INSTANCE_HOME: "/home/ana/agents/desk" });
  assert.match(said, /^Your aweb client is \/opt\/aweb\/0\.1\.12\/aweb$/m);
  assert.match(said, /^Where a text writes "\$AWEB_STANDING_CLIENT", write that path instead/m);
  assert.match(said, /\/home\/ana\/agents\/desk\/\.aweb-messages\/ and give it with --body-file\.$/m);
  assert.equal(say({}), "", "no agent of aweb");
});

test("in Codex the same commands stand in the home's own rules, written anew at each start and by nothing else", async (t) => {
  const home = homeOf(t), file = join(home, ".codex/rules/aweb.rules");
  assert.equal(writeCodexRules("/opt/my apps/aweb", home), null);
  const patterns = [...readFileSync(file, "utf8").matchAll(/^prefix_rule\(pattern = (\[.*\]), decision = "allow"\)$/gm)].map((m) => JSON.parse(m[1]));
  assert.ok(patterns.every(([client, ...command]) => client === "/opt/my apps/aweb" && command.length >= 1));
  assert.deepEqual(patterns.map(([, ...command]) => command.join(" ")), JSON.parse(readFileSync(new URL("../oats-package/capabilities/aweb-messaging/lib/unasked-commands.json", import.meta.url), "utf8")));
  assert.equal(readFileSync(file, "utf8").split("\n").filter((line) => line && !line.startsWith("#")).length, patterns.length);
  // A person's own rules beside them stay; a file that points elsewhere is replaced, and what it points to is not written.
  writeFileSync(join(home, ".codex/rules/default.rules"), "theirs");
  rmSync(file); writeFileSync(join(home, "elsewhere"), "kept"); symlinkSync(join(home, "elsewhere"), file);
  assert.equal(writeCodexRules("/opt/aweb", home), null);
  assert.ok(lstatSync(file).isFile());
  assert.deepEqual([readFileSync(join(home, "elsewhere"), "utf8"), readFileSync(join(home, ".codex/rules/default.rules"), "utf8")], ["kept", "theirs"]);
  // Through a link nothing is written.
  const other = homeOf(t), outside = homeOf(t);
  symlinkSync(outside, join(other, ".codex"));
  assert.match(writeCodexRules("/opt/aweb", other), /^this agent asks before it reads or answers a message: .*\.codex is not a folder\)$/);
  assert.deepEqual(readdirSync(outside), []);
});

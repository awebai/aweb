import "../scripts/test-file-tmpdir.mjs";
/** What an agent is told of a change of its rules (lib/rule-changes.mjs, feature live-rules). */
import test from "node:test";
import assert from "node:assert/strict";
import { NOTICE_TOKENS, renderChanges, ruleChanges, ruleParts, skillChanges, tokensOf } from "../lib/rule-changes.mjs";

const block = (id, text) => `<!-- oats:capability:${id} src=/home/a/.oats/modules/${id}/inject.md -->\n${text}\n<!-- /oats:capability:${id} -->`;
const where = { rulesFile: "/home/a/AGENTS.md", skillFile: (name) => `/home/a/.agents/skills/${name}/SKILL.md` };
const told = (before, after, skills = []) => renderChanges({ rules: ruleChanges(before, after), skills }, where);

test("a text is read as parts: each heading with its path, in the block of its capability", () => {
  const text = `# dev\n\nYou build.\n\n## Where\nHere.\n\n${block("acme.rules", "## Mail (`acme.rules`)\n\n### Send\nAlways.\n\n```sh\n# not a heading\nrun\n```")}`;
  assert.deepEqual(ruleParts(text).map(({ from, path }) => [from, path.join(" > ")]), [
    [null, "dev"], [null, "dev > Where"], ["acme.rules", "Mail (`acme.rules`) > Send"],
  ]);
  assert.match(ruleParts(text)[2].text, /# not a heading/);
});

test("a rule that went is told as no longer holding, with its text; a new one with its text", () => {
  const before = "# a\nBe kind.\n\n## Colours\nAnswer in red.\n", after = "# a\nBe kind.\n\n## Words\nAnswer in blue.\n";
  assert.equal(told(before, after), "NO LONGER HOLDS: \"a > Colours\"\n> Answer in red.\n\nNEW: \"a > Words\"\n> Answer in blue.");
});

test("a changed part tells only the points that changed: what it was, what it is now", () => {
  const before = block("acme.rules", "## Mail\n- Answer first.\n- Be short.\n- Use `red`.\n"), after = block("acme.rules", "## Mail\n- Answer first.\n- Be short.\n- Use `blue`.\n");
  assert.equal(told(before, after), "CHANGED: \"Mail\" (acme.rules)\nIt was:\n> - Use `red`.\nIt is now:\n> - Use `blue`.");
  assert.equal(told(after, `${after.replace("- Be short.\n", "")}`), "CHANGED: \"Mail\" (acme.rules)\nThis no longer holds:\n> - Be short.");
});

test("a text that is only wrapped, or that only stands elsewhere, did not change", () => {
  const text = "# a\nOne rule\nin two lines.\n\n## b\nB.\n\n## c\nC.\n";
  assert.deepEqual(ruleChanges(text, "# a\nOne rule in two lines.\n\n## c\nC.\n\n## b\nB.\n"), []);
  assert.deepEqual(ruleChanges(block("x", "## b\nB."), `${block("y", "")}\n${block("x", "## b\n\nB.\n")}`), []);
});

test("a renamed heading with the same words is no removed rule and no new one", () => {
  const [row, ...more] = ruleChanges("# a\n## Old name\n- One.\n- Two.\n", "# a\n## Old name\n- One.\n- Two.\n- Three.\n");
  assert.deepEqual([row.kind, row.was, row.now, more.length], ["changed", "", "- Three.", 0]);
});

test("skills: a new one with its file, a changed one to read again, a removed one", () => {
  const rows = skillChanges({ a: "1", b: "1", c: "1" }, { b: "2", c: "1", d: "1" });
  assert.deepEqual(rows, [{ kind: "gone", name: "a" }, { kind: "changed", name: "b" }, { kind: "new", name: "d" }]);
  const text = told("", "", rows);
  assert.match(text, /The skill a is gone\./);
  assert.match(text, /The skill b changed: read \/home\/a\/\.agents\/skills\/b\/SKILL\.md again/);
  assert.match(text, /New skill d: \/home\/a\/\.agents\/skills\/d\/SKILL\.md/);
});

test("a change over the limit names its parts and tells the agent to read them", () => {
  const long = "A rule that is long. ".repeat(NOTICE_TOKENS / 4);
  const text = told(`# a\n## Gone\n${long}\n`, `# a\n## Fresh\n${long.replaceAll("long", "short")}\n`);
  assert.ok(tokensOf(text) < 200, `${tokensOf(text)} tokens`);
  assert.match(text, /NO LONGER HOLDS, not one word of it:\n- "a > Gone"/);
  assert.match(text, /Read these parts in \/home\/a\/AGENTS\.md now, before you do anything else:\n- "a > Fresh"/);
  assert.doesNotMatch(text, /A rule that is/);
});

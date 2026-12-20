import "../scripts/test-file-tmpdir.mjs";
// The setup expert keeps the getting-started skill's newcomer voice (#1665, onboarding VM campaign):
// its first questions and its brief speak about the person's project, not OATS's model.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const flat = (rel) => readFileSync(join(ROOT, rel), "utf8").replace(/\s+/g, " ");

test("the setup expert talks to the person in everyday words", () => {
  const expert = flat("oats-package/capabilities/oats-setup/skills/oats-setup-expert/SKILL.md");
  assert.ok(expert.includes("**Talk to the person in everyday words.**"));
  assert.ok(expert.includes("Avoid OATS's and Git's own words, for example repository, member, host, workspace file, soul, instance"));
  assert.ok(expert.includes("with a recommended default"));
  // What the person must act on is shown exactly, and the briefing's rules come first (review H1).
  assert.ok(expert.includes("**When they must act on something exact, show it:**"));
  assert.ok(expert.includes("The briefing's rules on what the person types and on showing a change before a push come first."));
  // The example matches step 3, which adds the membership file to a repository on GitHub, with the change shown first (review H2).
  assert.ok(expert.includes("I'll show you the change before I save it there."));
});

test("tailoring the workspace keeps that voice, in its questions and its brief", () => {
  const tailor = flat("oats-package/capabilities/oats-onboarding/skills/oats-tailor-workspace/SKILL.md");
  assert.ok(tailor.includes("Talk to them in everyday words, as `/oats-setup-expert` says, in every question and in the brief (step 6), and show them what they must act on exactly, as it says."));
  assert.ok(!tailor.includes("where to read them (repository and path)"), "the brief names no repository paths");
});

// At this review checkpoint, the messaging steps say so and run nothing; the procedure stays in the frozen line.
test("tailoring: the messaging steps are not available at this review checkpoint, and run nothing", () => {
  const tailor = flat("oats-package/capabilities/oats-onboarding/skills/oats-tailor-workspace/SKILL.md");
  for (const [head, next] of [["## 3. Attach the person", "## 4. "], ["## 4. Tie the agents", "## 5. "], ["## 5. The approved channel route", "## 6. "]]) {
    const step = tailor.slice(tailor.indexOf(head), tailor.indexOf(next));
    assert.ok(step.includes("**Not available at this review checkpoint"), head);
  }
  assert.ok(!tailor.includes("/oats-aweb"), "no frozen-line provider skill is taught");
  assert.ok(!tailor.includes("/oats-host-delivery"), "no channel route is taught");
});

test("the setup expert's hand-over list matches the getting-started template, and its hand-back is in plain words", () => {
  const expert = flat("oats-package/capabilities/oats-setup/skills/oats-setup-expert/SKILL.md");
  const holds = expert.slice(expert.indexOf("It holds:"), expert.indexOf("It holds no secret"));
  for (const line of ["the host and its type: a monorepo, a dedicated host or the first repository", "the harness's channel mode", "what the person may want to know later"]) {
    assert.ok(holds.includes(line), `the list holds: ${line}`);
  }
  // Each of those is a line the template writes.
  const template = flat("skills/oats-getting-started/SKILL.md");
  for (const line of ["- Host: <owner>/<repo>, a monorepo | a dedicated host | the first repository", "- Messaging: not set up", "- Harness channel mode:", "- For the person, later:"]) {
    assert.ok(template.includes(line), `the template writes: ${line}`);
  }
  assert.ok(!expert.includes("oats.aweb-tasks"), "the entry skill writes no tasks default");
  const handBack = expert.slice(expert.indexOf("8. **Hand back to the person**"), expert.indexOf("These steps need oats.framework"));
  assert.ok(handBack.includes("in everyday words"));
  assert.ok(handBack.includes("with no versions"));
  assert.ok(!/OATS 0\.52\.0|session attach/.test(handBack), "no versions or attach commands in the hand-back");
  assert.ok(handBack.includes("give them the one line to type there only if they ask: `oats tui --dir D`"));
  // Messaging is not available at this review checkpoint: step 6 sets up none and teaches no provider act.
  const step6 = expert.slice(expert.indexOf("6. **Messaging"), expert.indexOf("7. **Sync, check, first working soul:**"));
  assert.ok(step6.includes("6. **Messaging: not available at this review checkpoint.**"));
  assert.ok(!expert.includes("/oats-aweb") && !expert.includes("read-only aweb check"), "no frozen-line provider act is taught");
  assert.ok(!expert.includes("own coordination, knowledge and tasks capabilities"), "tasks is authored only beside a tracker, on the person's yes");
  assert.ok(expert.includes("own coordination and knowledge capabilities, and, beside a tracker and on the person's yes, a tasks capability"));
  assert.ok(expert.includes("`<workspace>-<machine>-oats-setup-expert` on a machine that joins an existing workspace, or `<workspace>-oats-setup` when a soul holds the first name"));
});

test("the setup model names the framework's setup soul as onboard picks it, and every tasks provider", () => {
  const model = flat("oats-package/capabilities/oats-setup/skills/oats-setup-model/SKILL.md");
  assert.ok(model.includes("tasks (`oats.jira`, `oats.linear`, or a workspace's own)"));
  assert.ok(!model.includes("a soul of its own that holds `oats.setup`"));
  assert.ok(model.includes("among the souls that declare `oats.setup`, the workspace's own soul named `<workspace>-oats-setup-expert`, else `oats.framework`'s `oats-setup-expert`, else the first by name"));
  // The order and the names are the kernel's, pinned by behaviour in test/onboard.test.mjs ("#1665 D1: next.spawn takes the workspace's own setup soul, ...").
  assert.ok(model.includes("`<workspace>-<machine>-oats-setup-expert`"));
  assert.ok(model.includes("`<workspace>-oats-setup` when a soul of the workspace already holds the first name"));
  assert.ok(model.includes("Before `oats.framework` 1.18.0, add one like any soul (`/oats-workspace-config`)."));
  const soul = flat("oats-package/souls/oats-setup-expert/AGENTS.md");
  assert.ok(soul.includes("`<workspace>-oats-setup-expert` for a new workspace, and `<workspace>-<machine>-oats-setup-expert` on a machine that joins an existing one (`<workspace>-oats-setup` in place of the first when a soul of the workspace holds that name)"));
});

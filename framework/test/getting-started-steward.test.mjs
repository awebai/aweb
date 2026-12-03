// The getting-started skill's guidance, checked against the catalog and documented operator
// contracts: at this review checkpoint it installs nothing from this release, sets up no messaging and
// serves no machine found-list, and writes a workspace that resolves against the shipped catalog.
// Provider behaviour belongs to the package's executable tests.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (rel) => readFileSync(join(ROOT, rel), "utf8");
const skill = read("skills/oats-getting-started/SKILL.md");
const catalog = JSON.parse(read("package-catalog.json"));
const atLeast = (v, min) => {
  const a = v.split(".").map(Number), b = min.split(".").map(Number);
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i];
  return true;
};

test("the catalog lists the machine publisher, and oats.machine-care resolves to it", () => {
  const { url, path, ref } = catalog.packages["oats.machine"];
  assert.deepEqual({ url, path }, { url: "https://github.com/awebai/oats-machine.git", path: "oats-package" });
  assert.match(ref, /^v\d+\.\d+\.\d+$/);
  assert.equal(catalog.capabilities["oats.machine-care"], "oats.machine");
  assert.ok(read("docs/official-catalog.md").includes(`| \`oats.machine\` | \`${ref}\` | \`oats.machine-care\` | \`steward\`, \`technician\` |`));
});

test("every soul's harness is recorded before readiness and harness trust read it", () => {
  // '*' is every soul without its own entry, S and the souls spawned later included (#1665, further runs).
  const set = "oats soul launch set '*' --harness <harness> --dir D";
  const flat = skill.replace(/\s+/g, " ");
  assert.ok(flat.includes("So read `oats souls --dir D --json` first, in a new workspace too (a package soul may name its harness). For each row whose `launch.declared.harness` differs from `<harness>` and whose declared harness is installed and logged in here"), "a soul's declared harness keeps its own entry in every workspace, when it can run here");
  // A declared harness this machine lacks would leave the soul unable to run: it stays under '*' (#1726 review).
  assert.ok(flat.includes("A declared harness that isn't installed here stays under `'*'`, so the soul can run; name it in the hand-over"));
  const plan = skill.indexOf(`${set} --plan\n`), apply = skill.indexOf(`${set}\n`);
  assert.ok(plan > 0 && apply > plan, "planned, then applied");
  // A soul whose declared harness differs: its own entry, by the row's unambiguous key, with its model, plan first.
  const perSoul = "oats soul launch set <key> --harness <its harness> --model <its model> --dir D";
  const soulPlan = skill.indexOf(`${perSoul} --plan\n`), soulApply = skill.indexOf(`${perSoul}\n`);
  assert.ok(soulPlan > apply && soulApply > soulPlan, "the per-soul entry is planned, then applied, after '*'");
  assert.ok(flat.includes("Use the row's `key` (`<package>/<soul>` for a package's soul, so the name is never ambiguous), add `--model <its model>` only when `launch.declared.model` names one"));
  // S keeps the person's choice: its own entry only when it declares another harness, and only with <harness>.
  assert.ok(flat.includes("`S` is the exception: it always keeps `<harness>`, the person's choice in step 1. When `S` declares another harness, give it its own entry with `<harness>` instead"));
  const sSet = "oats soul launch set S --harness <harness> --dir D";
  const sPlan = skill.indexOf(`${sSet} --plan\n`), sApply = skill.indexOf(`${sSet}\n`);
  assert.ok(sPlan > soulApply && sApply > sPlan, "S's exception is planned, then applied, after the per-soul entries");
  assert.equal(skill.split("oats soul launch set S ").length, 3, "S alone appears only in its exception (plan and apply)");
  assert.ok(sApply < skill.indexOf("oats harness trust --dir D"), "S's entry before harness trust");
  assert.ok(apply < skill.indexOf("oats harness trust --dir D"), "before harness trust");
  assert.ok(apply < skill.indexOf("oats readiness --soul S --dir D --json"), "before readiness");
  assert.ok(apply < skill.indexOf("<next.spawn> --task-file D/.oats-handover.md --preview"), "before the spawn, which then takes no --harness");
});

test("only the sign-in route says the team is owned by the person's account", () => {
  const step5 = [skill.indexOf("## 5. "), skill.indexOf("## 6. ")];
  for (let i = skill.indexOf("owned by"); i !== -1; i = skill.indexOf("owned by", i + 1)) {
    const inStep5 = i > step5[0] && i < step5[1];
    const tagged = /signed in at step 5/.test(skill.slice(i - 120, i + 120));
    assert.ok(inStep5 || tagged, `"owned by" outside the sign-in route: ${skill.slice(i - 60, i + 60)}`);
  }
  assert.ok(!/owned by your account/.test(read("README.md")), "the README's default path says nothing about ownership");
});

// The onboarding VM campaign's newcomer runs (#1665): what the person is asked to do, and what changes on their computer.
test("getting-started: one yes covers the computer's changes; a refused step is never run another way", () => {
  const flat = read("skills/oats-getting-started/SKILL.md").replace(/\s+/g, " ");
  assert.ok(flat.includes("Never run `sudo` for something that was not on that list, even where no password is asked"));
  // The list comes from step 2's read-only checks, run before step 1's message (#1665 campaign review).
  assert.ok(flat.includes("**First, step 2's checks.** They only read, so run them before the message"));
  // A harness refusal is not routed around: ask once by name, retry once, else say what is missing.
  assert.ok(flat.includes("never run it another way (another shell, a script, a window you open)"));
  assert.ok(flat.includes("Never ask them to type a command with `!`."));
  assert.ok(!flat.includes("run that command in their own terminal, which you open for them"), "a refused step does not move to a window");
  assert.ok(flat.includes("PATH=\"$PATH:/sbin:/usr/sbin\" ldconfig -p"), "the Desktop's libraries are checked where a user's PATH lacks /sbin");
  assert.ok(flat.includes("**FUSE 2 missing:** install nothing."));
  assert.ok(flat.includes("`sudo -n true` is not one of those checks: it runs after the yes"), "no sudo, not even -n, before the yes");
  assert.ok(!/\|\| true`\)/.test(flat), "checks keep their exit status");
  assert.ok(!flat.includes("ask them to restart you"));
  assert.ok(!flat.includes("ask for it, and suggest none"), "the folder where agents live has a default");
  assert.ok(!/Ask for (?:its|their) (?:GitHub )?owner/.test(flat), "the host's owner is derived, not asked");
});

test("getting-started: an existing workspace names its setup expert after this machine", () => {
  const flat = read("skills/oats-getting-started/SKILL.md").replace(/\s+/g, " ");
  assert.ok(flat.includes("`--name <workspace>-<this machine's name>-oats-setup-expert`"));
  assert.ok(flat.includes("short hostname (`hostname -s`, never the full domain name)"));
  assert.ok(flat.includes("so a rerun derives the same name"), "a long name is shortened deterministically, never left to spawn");
  assert.ok(flat.includes("**An existing workspace's name** is its `--name` without the trailing `-oats-setup-expert`"));
  assert.ok(flat.includes("A new workspace keeps `next.spawn` as it is."));
  assert.ok(flat.includes("`I` is its instance name: the `--name` you spawned with"));
});

// The oats.aweb floors before 1.33.1, as the skill would write them: oats.aweb's
// refs are bare tags (`v1.33.1`). The framework's are prefixed refs (`framework/v…`,
// or the retired `oats-framework/v…`) and the skeleton's `oats.framework: v…` pin,
// so a framework release numbered 1.31.x or 1.32.x is not one of them.
const OLD_AWEB_LITERAL = /(?<!framework\/|oats\.framework: )v1\.3[12]\.\d/;

test("the skill's minimum is framework 1.19.0, with no messaging package gate, and the catalog meets it", () => {
  const flat = skill.replace(/\s+/g, " ");
  assert.ok(flat.includes("a new workspace needs `oats.framework` 1.19.0 or later.**"));
  assert.ok(flat.includes("If its version (after the last `/`) is below `1.19.0`, this OATS release is older than this skill"));
  assert.ok(flat.includes("its owner pins `oats.framework` 1.19.0 or later"));
  // The catalog read names only the framework: the retired messaging package is not in the catalog.
  assert.ok(skill.includes(`console.log(c.packages["oats.framework"].ref)' "$(oats root)/package-catalog.json"`));
  assert.ok(!skill.includes(`c.packages["oats.aweb"]`));
  assert.doesNotMatch(flat, /1\.18\.0/);
  assert.doesNotMatch(flat, OLD_AWEB_LITERAL);
  const fwRef = catalog.packages["oats.framework"].ref;
  const fw = fwRef.split("/").at(-1).replace(/^v/, "");
  // The step 4 example shows the catalog's framework ref, and the skeleton's pins its version.
  assert.ok(flat.includes(`for example \`${fwRef}\``));
  assert.ok(flat.includes(`oats.framework: v${fw} `));
  assert.ok(atLeast(fw, "1.19.0"), `catalog framework ${fw} is below the skill's minimum`);
});

test("a common hostname gets a keyed hash of the machine id, never the id itself", () => {
  assert.ok(skill.includes(`printf 'oats-machine-name:%s' "$(cat /etc/machine-id)" | sha256sum | cut -c1-8`));
  assert.ok(skill.includes(`| shasum -a 256 | cut -c1-8`));
  const flat = skill.replace(/\s+/g, " ");
  assert.ok(flat.includes("Never the id itself: the whole team sees this name, and the id is confidential (machine-id(5))."));
  assert.doesNotMatch(flat, /first eight characters of `\/etc\/machine-id`|IOPlatformUUID` on macOS, lowercased/);
});

test("getting-started writes no tasks default, and no live skill or reference teaches the retired aweb tasks provider", () => {
  const flat = skill.replace(/\s+/g, " ");
  // The framework ships no tasks provider: the skeleton has no tasks line, the hand-over no Tasks line.
  assert.doesNotMatch(skill, /\n  tasks: /);
  assert.doesNotMatch(flat, /- Tasks \(new workspace/);
  // Onboarding does not edit the team's instructions.
  assert.doesNotMatch(skill, /AWEB_TASKS_LINE|aw instructions set/);
  assert.ok(flat.includes("- **No messaging lines:** no `oats.aweb` package, `messaging` default, `teams` or `defaultTeam`."));
  const tailor = read("oats-package/capabilities/oats-onboarding/skills/oats-tailor-workspace/SKILL.md").replace(/\s+/g, " ");
  assert.ok(tailor.includes("The getting-started skill writes no tasks default, and the framework ships no tasks provider of its own."));
  assert.ok(tailor.includes("**No tracker:** author no tasks capability, and leave `defaults.tasks` out."));
  // A soul never holds two tasks providers.
  assert.ok(tailor.includes("(`E_SLOT_CONFLICT`)"));
  for (const file of ["skills/oats-getting-started/SKILL.md", "oats-package/capabilities/oats-onboarding/skills/oats-tailor-workspace/SKILL.md",
    "oats-package/capabilities/oats-setup/skills/oats-setup-expert/SKILL.md", "oats-package/capabilities/oats-setup/skills/oats-setup-model/SKILL.md",
    "docs/integrations.md", "docs/layers.md"]) {
    assert.ok(!read(file).includes("oats.aweb-tasks"), `${file} names no retired aweb tasks provider`);
  }
});

test("getting-started: the whole file is read, never a summary", () => {
  const [, front, body] = skill.split(/^---\n/m);
  const description = front.replace(/\s+/g, " ");
  assert.ok(description.includes("Read this file whole and follow it as written: a summary of it is not the procedure."), "the front-matter description says so");
  assert.ok(body.trimStart().startsWith(`**Read this whole file, never a summary of it.**`), "the body's first line says so");
  assert.ok(body.slice(0, body.indexOf("# Getting started")).replace(/\s+/g, " ").includes("get the whole file again from where you were given it, and follow it as written"));
  // This copy points to no frozen-line download of itself.
  assert.ok(!skill.includes("raw.githubusercontent.com/oats-project/oats"));
});

test("getting-started: one change per command, and a refused command is asked about, never re-sliced", () => {
  const flat = skill.replace(/\s+/g, " ");
  assert.ok(flat.includes("Run each change on the list as its own command, never batched with other changes, so that check sees it by the name their yes gave it (a fenced block below that makes one change on the list counts as one)."));
  assert.ok(flat.includes("never run it another way (another shell, a script, a window you open), and never split it into pieces or re-run its parts, `sudo` included: ask the person once, naming the change, whether you may make it, and try again once on their yes."));
});

test("getting-started: the time budget", () => {
  const flat = skill.replace(/\s+/g, " ");
  assert.ok(flat.includes("**The time budget.** The whole setup should take a few minutes, and only seconds of the person's time"));
  assert.ok(!flat.includes("the setup expert installs it later"), "the setup expert has no Desktop step of its own");
  // /oats-upgrade is the route that installs it later: its Desktop step covers a host without one.
  const upgrade = read("oats-package/capabilities/oats-setup/skills/oats-upgrade/SKILL.md").replace(/\s+/g, " ");
  assert.ok(upgrade.includes("On a host without it, ask whether they want it installed: a getting-started hand-over whose Desktop line says \"not installed\" left it to this skill."));
  assert.ok(upgrade.includes("**The Desktop**, where it is installed, and on a host without it when the person wants it: version `$V`"));
  assert.ok(upgrade.includes("A first install is the same step, and the same release's Desktop"));
});

test("getting-started: a terminal window that systemd-run can't open is started directly before a typed command", () => {
  const flat = skill.replace(/\s+/g, " ");
  assert.ok(flat.includes(`If \`systemd-run\` fails (for example "Failed to connect to bus", when there is no user session bus), start the terminal directly, detached, before you give them a command to type: \`setsid -f xdg-terminal-exec sh "F" </dev/null >/dev/null 2>&1\`, or \`setsid -f x-terminal-emulator -e sh "F" </dev/null >/dev/null 2>&1\`.`));
  // Without -f and the redirections, setsid runs the terminal in the foreground and the agent's command blocks until the window closes.
  assert.ok(!/setsid (?!-f )/.test(flat), "every setsid start is detached");
  assert.ok(flat.includes(`when they are unset, don't guess them: take "When no window opens".`));
  // Either way the window is asked about, never assumed.
  const fallback = flat.indexOf("setsid -f xdg-terminal-exec");
  assert.ok(fallback > 0 && fallback < flat.indexOf("ask whether the window opened (a command that started is no proof of one)"));
});

test("getting-started: gh's login is always checked, even right after step 2 installs gh, before a device login", () => {
  const flat = skill.replace(/\s+/g, " ");
  assert.ok(flat.includes("Always run this check, even when step 2 just installed gh (an existing gh config or `GH_TOKEN` may already log it in), and start the device login below only if it says gh is not logged in."));
  assert.ok(flat.indexOf("Always run this check, even when step 2 just installed gh") < flat.indexOf("nohup gh auth login --web"));
});

test("getting-started: a monorepo host's two setup files are on the one yes, and committed without asking again", () => {
  const flat = skill.replace(/\s+/g, " ");
  assert.ok(flat.includes("or, when the host is an existing repository (a monorepo), the two setup files committed and pushed straight to `<owner>/<repo>`'s default branch, which runs its automatic checks or deploys if it has any (or a pull request, step 7)."));
  assert.ok(flat.includes("**A monorepo:** push the commit to its default branch on step 1's yes, which named it, without asking again; show the person the files only if they ask."));
  assert.ok(!flat.includes("commit to its default branch only on their yes"), "no second question for the monorepo commit");
  // A shared repository, a protected branch or a refused push takes a pull request, and the hand-over is written only after it merged.
  assert.ok(flat.includes("When others can push to the repository (`gh api repos/<owner>/<repo>/collaborators --jq length` prints more than 1, or fails), its default branch `<branch>` is protected (`gh api repos/<owner>/<repo>/branches/<branch> --jq .protected` prints `true`, `gh api repos/<owner>/<repo>/rules/branches/<branch> --jq length` prints more than 0, or either fails), or the push is refused: push a branch instead, open a pull request, tell them, and stop until it is merged."));
  assert.ok(flat.includes("skeleton committed (pushed | merged from <url>)"));
  assert.ok(!flat.includes("in pull request <url>"), "the spawn never waits on an open pull request");
});

test("getting-started: a free plan's upgrade 403 on the rules read counts as no rules, as oats-workspace-config's check does", () => {
  const flat = skill.replace(/\s+/g, " ");
  // A private repository on a free plan answers the rules read with 403 "Upgrade to GitHub Pro": the plan has no rulesets, so nothing guards the branch.
  assert.ok(flat.includes("A 403 from the rules read saying the feature needs an upgrade (\"Upgrade to GitHub Pro or make this repository public\") is not a failure: the repository's plan has no rulesets, so it counts as 0."));
  const config = readFileSync(new URL("../oats-package/capabilities/oats-setup/skills/oats-workspace-config/SKILL.md", import.meta.url), "utf8").replace(/\s+/g, " ");
  assert.ok(config.includes("A 403 there saying the feature needs an upgrade means the plan has no rulesets, which counts as `0`."), "the two skills keep one rule for the plan's 403");
});

test("getting-started: a new workspace's default name is the repository's, the folder's only without one", () => {
  const flat = skill.replace(/\s+/g, " ");
  assert.ok(flat.includes("Default: their project's name: its repository's name when it has one, else its folder's (the repository's wins when they differ)"));
  assert.ok(!flat.includes("(its repository's, or its folder's)"), "no default that leaves the choice open");
});

test("getting-started: the hand-off is in plain words; what the person may want later goes to the hand-over file", () => {
  const flat = skill.replace(/\s+/g, " ");
  assert.ok(flat.includes(`name no versions (Git's, OATS's or any other), no package sources (a PPA, say) and no internal flags or codes (a "development-channel flag", a "channel-not-connected", say). When you name the setup expert as the Desktop lists it, use its display form, never its instance name. Anything they may want to know later goes in the hand-over file, for the setup expert, not in this message.`));
  assert.ok(flat.includes("- For the person, later: <what they may want to know but the hand-off message leaves out"));
});

test("getting-started: the Desktop's system libraries are among step 2's checks, run before step 1's list", () => {
  const loop = `for l in libasound.so.2 libfuse.so.2; do PATH="$PATH:/sbin:/usr/sbin" ldconfig -p | grep -q "$l" || echo "MISSING $l"; done`;
  assert.equal(skill.split(loop).length, 2, "one copy of the check");
  const step2 = skill.indexOf("## 2. Check"), check = skill.indexOf(loop);
  // With the read-only checks at step 2's head, before the installs (the Linux bullets).
  assert.ok(check > step2 && check < skill.indexOf("- **Versions:**", step2), "beside the other read-only checks");
  const flat = skill.replace(/\s+/g, " ");
  assert.ok(flat.includes("On Linux x64 they include the Desktop's system libraries: a missing one goes on the list as a system package, dropped if they decline the Desktop, so the Desktop's install needs no second yes."));
  assert.ok(flat.includes("**ALSA missing:** the Desktop needs it, so step 1's list names its package, to install with the other system packages"));
});

test("tailoring: tasks has one rule per case, no tasks capability without a tracker and an offer beside one", () => {
  const tailor = read("oats-package/capabilities/oats-onboarding/skills/oats-tailor-workspace/SKILL.md").replace(/\s+/g, " ");
  assert.ok(tailor.includes("Author coordination and knowledge, and tasks when its rule below says so"));
  assert.ok(!tailor.includes("Author coordination, knowledge and tasks as plain capabilities"), "tasks is not authored in every case");
  assert.ok(tailor.includes("**No tracker:** author no tasks capability, and leave `defaults.tasks` out."));
  assert.ok(tailor.includes("**Beside a tracker** (GitHub issues, or another tasks tool): offer to make a tasks capability for their use case."));
  assert.ok(tailor.includes("their labels and states, who files issues and who closes them, and what agents may do there"));
  assert.ok(tailor.includes("as this workspace's own capability (over `gh issue` for GitHub issues)"));
  assert.ok(tailor.includes("Don't leave the tracker unconnected without asking, and don't pin a generic provider in its place."));
  assert.ok(tailor.includes("default (`E_SLOT_CONFLICT`): the workspace's tasks capability goes in `defaults.tasks`."));
  assert.ok(!tailor.includes("the tracker's capability replaces `none`"), "the old rule that pinned a provider beside a tracker");
  assert.ok(read("docs/integrations.md").replace(/\s+/g, " ").includes("The setup expert then offers to make a tasks capability of the workspace's own for that tracker"));
  // The conversation is the setup expert's own; a sub-agent writes the files; the manifest fills the tasks slot.
  assert.ok(tailor.includes("You hold that conversation with the person yourself; a sub-agent only writes the files after it. Its manifest declares `\"layer\": \"tasks\"`"));
  // getting-started promises no connection.
  const gs = skill.replace(/\s+/g, " ");
  assert.ok(!/setup assistant connects them|setup expert connects the tracker/.test(gs));
});

test("a soul whose declared harness differs from this machine's '*' gets its own entry where souls are added later", () => {
  const tailor = read("oats-package/capabilities/oats-onboarding/skills/oats-tailor-workspace/SKILL.md").replace(/\s+/g, " ");
  const pins = read("oats-package/capabilities/oats-setup/skills/oats-package-pins/SKILL.md").replace(/\s+/g, " ");
  for (const [name, text] of [["oats-tailor-workspace", tailor], ["oats-package-pins", pins]]) {
    assert.match(text, /`souls\.launch\."\*"`[^.]*wins over [^.]*own `launch:`/, `${name} says '*' wins over a new soul's launch:`);
    assert.ok(text.includes("`oats soul launch set <key> --harness <its harness> --plan`, then without `--plan`"), `${name} plans the per-soul entry first`);
    assert.ok(text.includes("`--model <its model>` when it names one"), `${name} carries the model`);
    assert.ok(text.includes("plan first (from OATS 0.53.0)"), `${name} names the OATS version that has the command`);
    assert.match(text, /differs from [^.]*and is installed and logged in on this machine/, `${name} keeps a declared harness only when it is installed here`);
    assert.ok(text.includes("A declared harness that isn't installed here stays under `'*'`, so the soul can run; tell the person."), `${name} leaves a missing harness under '*'`);
  }
  // '*' replaces the model too: a reviewer on the developers' harness with another model keeps it, and its preview proves it.
  for (const [name, text] of [["oats-tailor-workspace", tailor], ["oats-package-pins", pins], ["oats-getting-started", skill.replace(/\s+/g, " ")]]) {
    assert.match(text, /Check (a|the|a new) reviewer soul by its model too, since `'\*'` replaces the model as well as the harness/, `${name} checks the reviewer's model`);
    assert.match(text, /where it declares (the same harness as `'\*'`|`<harness>`) but another model, give it its own entry the same way, with `--harness <its harness> --model <its model>`/, `${name} gives a same-harness reviewer its own entry with its model`);
    assert.ok(text.includes("must show a `launch.effective` model from a family other than the developers'"), `${name} checks the reviewer's preview`);
    assert.ok(text.includes("Where its declared model can't run here, set one that can, from another family;"), `${name} falls back to a runnable model from another family`);
    assert.match(text, /with none, (tell the person|name it in the hand-over \("For the person, later"\):) its reviews share the developers' model\./, `${name} tells the person when no other family can run`);
  }
});

// Only OATS 0.69.13 and later ship the catalog's "Coordination templates", and oats.framework admits older kernels: the skills name the template.
test("onboarding names the engineering template's repository, not only the installed kernel's catalog", () => {
  const adapt = read("oats-package/capabilities/oats-coordination-setup/skills/adapt-to-the-organisation/SKILL.md").replace(/\s+/g, " ");
  const tailor = read("oats-package/capabilities/oats-onboarding/skills/oats-tailor-workspace/SKILL.md").replace(/\s+/g, " ");
  for (const [name, text] of [["adapt-to-the-organisation", adapt], ["oats-tailor-workspace", tailor]]) {
    assert.ok(text.includes("the engineering template, `oats-project/oats-engineering-coordination`"), `${name} names the template's repository`);
    assert.ok(text.includes("latest `template-v*` tag"), `${name} copies the latest template release`);
    assert.ok(text.includes("from OATS 0.69.13, the installed kernel's `docs/official-catalog.md`") || text.includes("From OATS 0.69.13, the installed kernel's `docs/official-catalog.md`"), `${name} dates the catalog's list`);
  }
});

test("getting-started: a person with no GitHub account is helped to make one, and gh is installed for them", () => {
  const flat = skill.replace(/\s+/g, " ");
  assert.ok(flat.includes("**No GitHub account.** Their agents' shared setup and their projects live on GitHub. When gh is not logged in, ask in the same message whether they have a GitHub account."));
  assert.ok(flat.includes("gh goes on the list of changes like any missing tool, and you install it."));
  assert.ok(flat.includes("open GitHub's sign-up page in their browser first: `open https://github.com/signup` on macOS, `xdg-open https://github.com/signup` on Linux"));
  assert.ok(flat.includes("in their browser, never in this conversation"), "the account's password never reaches the agent");
  // The sign-up comes before the device login, which runs unchanged after it.
  assert.ok(flat.indexOf("open GitHub's sign-up page") < flat.indexOf("nohup gh auth login --web"));
});


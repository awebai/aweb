import "../scripts/test-file-tmpdir.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { LAUNCH_HARNESSES, launchShellCommand, machineLaunchConfigsFile, parseLaunchCommand, planLaunch, renderLaunchCommand, renderLaunchRecipe, resolveLaunchSelection, resolveModelPreference, resumeConversation } from "../lib/core.mjs";
import { tmuxActivity } from "../lib/turn-activity.mjs";
import { opencodeInspectState, opencodeModelRow, opencodeReady, opencodeShown, opencodeShowsPaste, opencodeTakesInput } from "../lib/opencode-screen.mjs";
import { createLaunchPromptController, neverSettled, opencodeReadyScreens } from "../lib/launch-prompts.mjs";

const base = mkdtempSync(join(tmpdir(), "oats-opencode-"));
test.after(() => rmSync(base, { recursive: true, force: true }));
const shq = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
const recipe = ({ model = "anthropic/claude-sonnet-4-5", env = {}, yolo } = {}) => ({ version: 2, harness: "opencode", executable: "/usr/bin/true", args: [], env, model, ...(yolo === undefined ? {} : { yolo }), hooks: { launch: {}, env: {}, contributions: [] } });
const plan = (r, env = process.env) => planLaunch({ home: base, instance: "fixture", meta: { launch: r }, env });
const refused = (r, env) => { try { plan(r, env); } catch (e) { return e; } return null; };

test("opencode is a harness the kernel selects", () => {
  assert.equal(LAUNCH_HARNESSES.includes("opencode"), true);
});

test("an opencode model is provider/model: the first such entry, its thinking suffix dropped; a bare id names no provider", () => {
  assert.equal(resolveModelPreference("anthropic/claude-sonnet-4-5", "opencode"), "anthropic/claude-sonnet-4-5");
  assert.equal(resolveModelPreference("sonnet, openai/gpt-5.2:high, anthropic/claude-sonnet-4-5", "opencode"), "openai/gpt-5.2");
  assert.equal(resolveModelPreference("openrouter/anthropic/claude-sonnet-4-5", "opencode"), "openrouter/anthropic/claude-sonnet-4-5");
  for (const none of ["", "sonnet", "claude-sonnet-4-5:high", "/claude", "anthropic/"]) assert.equal(resolveModelPreference(none, "opencode"), "", none);
  // A provider id is letters, digits and single dashes, so that each has a key variable no other
  // id has: these would share one with vendor-eu, wafer-ai, anthropic.
  assert.equal(resolveModelPreference("vendor-eu/model-a", "opencode"), "vendor-eu/model-a");
  for (const alias of ["vendor_eu/model-b", "wafer.ai/model-c", "Anthropic/claude", "vendor--eu/x", "-vendor/x", "vendor-/x", "vendor eu/x"]) assert.equal(resolveModelPreference(alias, "opencode"), "", alias);
});

test("opencode starts as its terminal interface on a server of its own, with no prompt on its command line, and is re-rendered as written", () => {
  const home = "/tmp/it's home";
  const bare = renderLaunchRecipe(recipe({ env: { OPENCODE_ANTHROPIC_API_KEY: { fromFile: "/srv/login/opencode-token" } } }), { home, instance: "n" });
  assert.equal(bare, `OATS_INSTANCE='n' OATS_INSTANCE_HOME=${shq(home)} OPENCODE_ANTHROPIC_API_KEY="$OATS_LAUNCH_REF_OPENCODE_ANTHROPIC_API_KEY" '/usr/bin/true' --standalone --model 'anthropic/claude-sonnet-4-5'`);
  const yolo = renderLaunchRecipe({ ...recipe({ yolo: true }), args: ["--agent", "build"], hooks: { launch: { opencode: "--print-logs" }, env: {}, contributions: [] } }, { home, instance: "n" });
  assert.equal(yolo, `OATS_INSTANCE='n' OATS_INSTANCE_HOME=${shq(home)} '/usr/bin/true' --standalone --model 'anthropic/claude-sonnet-4-5' --auto '--agent' 'build' --print-logs`);
  // opencode sends a prompt given at start before its configured model applies (seen on 2.6.7).
  for (const c of [bare, yolo]) assert.equal(c.includes("--prompt"), false, c);
  for (const c of [bare, yolo]) assert.equal(renderLaunchCommand(parseLaunchCommand(c).tokens), c, "still a shape the kernel re-renders");
  assert.throws(() => renderLaunchRecipe(recipe(), { home, instance: "n", resume: { sessionId: "ses_1", prompt: "go on" } }), /opencode has no resume rendering/);
});

test("the command a pane runs gives opencode its model in its configuration, confined to that model's provider with the launch's one credential", () => {
  const command = renderLaunchRecipe(recipe({ model: "openrouter/anthropic/claude-sonnet-4-5" }), { home: base, instance: "n" });
  const shell = launchShellCommand(command, base, "opencode");
  const set = [...shell.matchAll(/ OPENCODE_CONFIG_CONTENT='([^']*)' /g)];
  assert.equal(set.length, 1, shell);
  assert.deepEqual(JSON.parse(set[0][1]), { model: "openrouter/anthropic/claude-sonnet-4-5", enabled_providers: ["openrouter"],
    // The provider and the model are shown by their ids, so that the screen says which they are.
    provider: { openrouter: { name: "openrouter", options: { apiKey: "{env:OPENCODE_OPENROUTER_API_KEY}" }, models: { "anthropic/claude-sonnet-4-5": { name: "anthropic/claude-sonnet-4-5" } } } } });
  // opencode's terminal interface takes no model on its command line (2.6.7): what runs carries none.
  assert.equal(shell.includes("--model"), false, shell);
  assert.ok(shell.endsWith(`'/usr/bin/true' --standalone`), shell);
  assert.equal(command.includes("--model 'openrouter/anthropic/claude-sonnet-4-5'"), true, "the recorded command names the model, as every harness's does");
  assert.ok(shell.indexOf("OPENCODE_CONFIG_CONTENT=") < shell.indexOf("'/usr/bin/true'"), "set for the harness, before it");
  // What is persisted never carries it: it is derived from the model the command runs.
  assert.equal(command.includes("OPENCODE_CONFIG_CONTENT"), false);
  assert.equal(launchShellCommand(renderLaunchRecipe({ ...recipe(), harness: "claude", model: null }, { home: base, instance: "n" }), base, "claude").includes("OPENCODE_CONFIG_CONTENT"), false);
  // A command with no model is never run: the same refusal as the launch's own check.
  assert.throws(() => launchShellCommand(renderLaunchRecipe(recipe({ model: null }), { home: base, instance: "n" }), base, "opencode"), (e) => e.code === "E_OPENCODE_MODEL_REQUIRED");
  for (const env of [{ OPENCODE_CONFIG_CONTENT: "{}" }]) assert.equal(refused(recipe({ env: { ...env, OPENCODE_ANTHROPIC_API_KEY: "fixture-key" } }))?.code, "E_LAUNCH_ENV_CONFLICT");
});

test("choosing a model of a provider opencode cannot use here says so, from the flag, a launch configuration, a launch preference and the soul; a usable entry beside it is taken", () => {
  const agent = { harness: "opencode" };
  const chosen = (o) => { try { return resolveLaunchSelection({ agent, ...o }); } catch (e) { return e; } };
  const shutOut = (e, provider, what) => {
    assert.equal(e?.code, "E_MODEL_UNKNOWN", what);
    assert.equal(e.message.startsWith(`the provider ${provider} (model `), true, e.message);
    assert.match(e.message, /cannot be used with opencode here yet; nothing was started\. .*lower-case letters, digits and single dashes/, what);
  };
  shutOut(chosen({ selection: { harness: "opencode", model: "wafer.ai/model-c" } }), "wafer.ai", "--model");
  shutOut(chosen({ selection: { harness: "opencode", model: "sonnet, vendor_eu/model-b:high" } }), "vendor_eu", "--model, a list");
  shutOut(chosen({ launchConfigs: { oc: { harness: "opencode", model: "wafer.ai/model-c" } }, selection: { launchConfig: "oc" } }), "wafer.ai", "a named launch configuration");
  shutOut(chosen({ launchConfigs: { oc: { harness: "opencode", default: true, model: "wafer.ai/model-c" } }, selection: { harness: "opencode" } }), "wafer.ai", "the harness default configuration");
  shutOut(chosen({ selection: {}, preference: { harness: "opencode", model: "Anthropic/claude", from: "machine" } }), "Anthropic", "a launch preference");
  shutOut(chosen({ agent: { harness: "opencode", model: "wafer.ai/model-c" }, selection: {} }), "wafer.ai", "the soul");
  // A usable entry beside a shut-out one is taken, and a preference of bare ids keeps its own words.
  assert.equal(chosen({ selection: { harness: "opencode", model: "wafer.ai/model-c, anthropic/claude-haiku-4-5" } }).model, "anthropic/claude-haiku-4-5");
  const bare = chosen({ selection: { harness: "opencode", model: "sonnet" } });
  assert.equal(bare?.code, "E_MODEL_UNKNOWN"); assert.match(bare.message, /has no entry usable by harness opencode/);
  // Another harness's preference with such an entry is not opencode's to explain.
  assert.match(chosen({ agent: { harness: "claude" }, selection: { harness: "claude", model: "wafer.ai/model-c" } })?.model ?? "wafer.ai/model-c", /wafer\.ai\/model-c/);
});

test("an opencode launch that gives opencode a prompt at start is refused, from a launch configuration or a capability", () => {
  const key = { OPENCODE_ANTHROPIC_API_KEY: "fixture-key" };
  const rendered = (r) => { try { launchShellCommand(renderLaunchRecipe(r, { home: base, instance: "n" }), base, r.harness); } catch (e) { return e; } return null; };
  const said = (e, what) => {
    assert.equal(e?.code, "E_LAUNCH_ARG_CONFLICT", what);
    assert.match(e.message, /opencode sends a prompt given at start before its model applies.*nothing was started/);
    assert.equal(e.message.includes("do this"), false, "an argument's value is not printed");
  };
  // A launch configuration's args: refused when the launch is planned, before anything is made.
  for (const args of [["--prompt", "do this"], ["--auto", "--prompt=do this"], ["-p", "do this"], ["-cp", "do this"], ["-p=do this"]]) {
    said(refused({ ...recipe({ env: key }), args }), JSON.stringify(args));
    said(rendered({ ...recipe({ env: key }), args }), JSON.stringify(args));
  }
  // A capability's launch arguments (a string, in the grammar of a launch command). They are the
  // recorded contributions of a real capability, so here they are shown at the command that would
  // run: none that carries a prompt is rendered, whatever recorded it.
  const hooked = (launch) => ({ ...recipe({ env: key }), hooks: { launch: { opencode: launch }, env: {}, contributions: [] } });
  for (const launch of ["--prompt 'do this'", "--print-logs -p 'do this'", "--prompt=dothis"]) said(rendered(hooked(launch)), launch);
  // Other options pass, and another harness's -p is its own.
  for (const args of [["--auto", "--print-logs"], ["--log-level", "debug"]]) { assert.equal(refused({ ...recipe({ env: key }), args }), null, JSON.stringify(args)); assert.equal(rendered({ ...recipe({ env: key }), args }), null); }
  assert.equal(rendered(hooked("--print-logs")), null);
  assert.equal(rendered({ ...recipe(), harness: "claude", model: null, args: ["-p", "x"] }), null);
});

test("an opencode launch that names no model is refused: opencode would choose a provider nobody chose", () => {
  const key = join(base, "key"); writeFileSync(key, "fixture-key\n");
  const e = refused(recipe({ model: null, env: { OPENCODE_ANTHROPIC_API_KEY: { fromFile: key } } }));
  assert.equal(e?.code, "E_OPENCODE_MODEL_REQUIRED");
  assert.match(e.message, /Add --model <provider>\/<model> to this command/);
  assert.match(e.message, /nothing was started/);
  assert.equal(planLaunch({ home: base, instance: "fixture", meta: { launch: recipe({ model: null }) }, env: process.env, preview: true }).preflight.some((p) => p.code === "E_OPENCODE_MODEL_REQUIRED"), true);
});

test("an opencode launch whose model's provider has no credential of its own is refused, never started on another provider or with another's key", () => {
  const empty = join(base, "empty"); writeFileSync(empty, "\n");
  const said = (env, model) => {
    const e = refused(recipe({ env, ...(model ? { model } : {}) }), { ...process.env, EMPTY_SRC: "" });
    assert.equal(e?.code, "E_OPENCODE_CREDENTIAL_MISSING", JSON.stringify(env));
    assert.equal(e.message.includes("fixture-key"), false);
    return e.message;
  };
  // Each says the one thing to do next: where no key is named, the file and the line to add.
  // A provider's own variable, and the one name every provider once shared, are not its key.
  for (const env of [{}, { ANTHROPIC_API_KEY: "fixture-key" }, { OPENCODE_PROVIDER_API_KEY: "fixture-key" }]) {
    const message = said(env);
    assert.match(message, /no API key for anthropic, the provider of the model anthropic\/claude-sonnet-4-5, so nothing was started: it is never started on another provider\./);
    assert.ok(message.includes(` add this line to ${machineLaunchConfigsFile()} `), message);
    assert.ok(message.endsWith("launch-configs: { opencode: { harness: opencode, default: true, env: { OPENCODE_ANTHROPIC_API_KEY: { fromFile: /absolute/path/to/the/key } } } }"), message);
  }
  assert.ok(said({ OPENCODE_ANTHROPIC_API_KEY: { fromFile: empty } }).includes(`The key file ${empty} is empty: put anthropic's API key in it`));
  assert.match(said({ OPENCODE_ANTHROPIC_API_KEY: { fromEnv: "EMPTY_SRC" } }), /OPENCODE_ANTHROPIC_API_KEY is set, and empty \(it is read from EMPTY_SRC\)/);
  assert.match(said({ OPENCODE_ANTHROPIC_API_KEY: "" }), /OPENCODE_ANTHROPIC_API_KEY is set, and empty: /);
  // A key is its provider's: a model of another provider does not get it.
  const crossed = said({ OPENCODE_ANTHROPIC_API_KEY: "fixture-key" }, "openrouter/model-b");
  assert.match(crossed, /no API key for openrouter, the provider of the model openrouter\/model-b, so nothing was started/);
  assert.match(crossed, /It has anthropic's \(OPENCODE_ANTHROPIC_API_KEY\), which is given to no other provider\./);
  assert.ok(crossed.endsWith("env: { OPENCODE_OPENROUTER_API_KEY: { fromFile: /absolute/path/to/the/key } } } }"), crossed);
  // An id that would share another's key variable is no model the launch runs, whatever key is there.
  for (const alias of ["vendor_eu/model-b", "wafer.ai/model-c", "Anthropic/claude"]) {
    const e = refused(recipe({ model: alias, env: { OPENCODE_VENDOR_EU_API_KEY: "fixture-key", OPENCODE_WAFER_AI_API_KEY: "fixture-key", OPENCODE_ANTHROPIC_API_KEY: "fixture-key" } }));
    assert.equal(e?.code, "E_MODEL_UNKNOWN", alias);
    // It says that this provider cannot be used yet, and why: not a typo to correct.
    assert.match(e.message, new RegExp(`^the provider ${alias.split("/")[0].replace(".", "\\.")} \\(model .*\\) cannot be used with opencode here yet; nothing was started\\. .*lower-case letters, digits and single dashes`), e.message);
    assert.throws(() => launchShellCommand(renderLaunchRecipe(recipe({ model: alias }), { home: base, instance: "n" }), base, "opencode"), (x) => x.code === "E_MODEL_UNKNOWN");
  }
  assert.equal(refused(recipe({ model: "vendor-eu/model-a", env: { OPENCODE_VENDOR_EU_API_KEY: "fixture-key" } })), null);
  const key = join(base, "key"); writeFileSync(key, "fixture-key\n");
  for (const value of ["fixture-key", { fromFile: key }, { fromEnv: "SRC" }]) assert.equal(refused(recipe({ env: { OPENCODE_ANTHROPIC_API_KEY: value } }), { ...process.env, SRC: "fixture-key" }), null, JSON.stringify(value));
  // Another model of the same provider, and a launch that holds both providers' keys.
  assert.equal(refused(recipe({ model: "anthropic/model-b", env: { OPENCODE_ANTHROPIC_API_KEY: "fixture-key" } })), null);
  assert.equal(refused(recipe({ model: "openrouter/model-b", env: { OPENCODE_ANTHROPIC_API_KEY: "fixture-key", OPENCODE_OPENROUTER_API_KEY: "fixture-key-2" } })), null);
  const hooked = recipe(); hooked.hooks.env.OPENCODE_ANTHROPIC_API_KEY = "fixture-key";
  assert.equal(refused(hooked), null, "a capability may supply the credential");
});

test("a lost opencode session starts fresh, and its turn is not reported", () => {
  assert.deepEqual(resumeConversation(base, { harness: "opencode", createdAt: "2026-12-22T00:00:00Z" }), { harness: "opencode", reason: "resume-unproven" });
  assert.equal(tmuxActivity(base, { startedAt: "2026-12-22T00:00:00Z", harness: "opencode" }), null);
});

// Screens captured from opencode 2.6.7 in a 120x30 pane, started as the kernel starts it with the
// model anthropic/claude-haiku-4-5 and a wrong key. The `styled-` ones keep the terminal's colours
// (tmux capture-pane -e), as the kernel reads a screen before it types: opencode's placeholder is
// told from a person's words by its colour. Only the directory in the status row was
// replaced, and the blank rows at the end dropped. What the kernel reads of opencode's screen is
// tied to these rows: when the machine script installs another opencode version, retake the
// captures on it and run this file and the opencode test of organisation.test.mjs against it.
const screen = (name) => readFileSync(new URL(`./helpers/opencode-screens/2.6.7-${name}.txt`, import.meta.url), "utf8");
const MODEL = "anthropic/claude-haiku-4-5";

test("the row under opencode's input box says which model and provider a message goes to", () => {
  assert.equal(opencodeShown(MODEL), "claude-haiku-4-5 anthropic");
  assert.equal(opencodeShown("openrouter/anthropic/claude-sonnet-4-5"), "anthropic/claude-sonnet-4-5 openrouter");
  assert.equal(opencodeModelRow(screen("home-ready")), "claude-haiku-4-5 anthropic");
  // The start of every opencode: its own default model, before the configured one applies.
  assert.equal(opencodeModelRow(screen("home-default-model")), "Big Pickle OpenCode");
  assert.equal(opencodeModelRow(screen("session-after-first-message")), "claude-haiku-4-5 anthropic");
  for (const none of ["", "$ \n", "Build · claude-haiku-4-5 anthropic\n"]) assert.equal(opencodeModelRow(none), null, JSON.stringify(none));
});

test("opencode is ready for its task when its input box shows its placeholder on the configured model", () => {
  assert.equal(opencodeReady(screen("home-ready"), MODEL), true);
  assert.equal(opencodeReady(screen("home-default-model"), MODEL), false);
  assert.equal(opencodeReady(screen("home-pasted"), MODEL), false, "a box that holds text is not an empty one");
  assert.equal(opencodeReady(screen("home-ready"), "anthropic/claude-haiku-4-5-20251001"), false);
  assert.equal(opencodeReady(screen("home-ready"), "openrouter/claude-haiku-4-5"), false);
});

test("opencode takes input only on the agent's model and an empty box, and its placeholder is empty only in its own colour", () => {
  // Input is typed on an empty box only: text there would be joined to it and submitted with it.
  for (const name of ["styled-home-ready", "styled-session-after-first-message", "session-after-first-message"]) {
    assert.equal(opencodeTakesInput(screen(name), MODEL), true, name);
    assert.equal(opencodeInspectState(screen(name), MODEL), null, name);
  }
  // A draft, whatever its words: here one that begins as opencode's placeholder does.
  for (const name of ["styled-home-lookalike-draft", "styled-session-draft", "styled-home-pasted-lines", "home-pasted", "home-pasted-two-lines", "home-pasted-lines"]) {
    assert.equal(opencodeTakesInput(screen(name), MODEL), false, name);
    assert.equal(opencodeInspectState(screen(name), MODEL), "blocked", name);
  }
  // The placeholder's words in a colour that was not read (a capture without colours), or in
  // another colour than the captured one, are taken for a draft: waiting is recoverable.
  const recoloured = screen("styled-home-ready").replace("\x1b[38;2;128;128;128mAsk anything", "\x1b[38;2;200;200;200mAsk anything");
  assert.notEqual(recoloured, screen("styled-home-ready"));
  for (const [name, text] of [["no colours", screen("home-ready")], ["another colour", recoloured]]) {
    assert.equal(opencodeTakesInput(text, MODEL), false, name);
    assert.equal(opencodeInspectState(text, MODEL), "blocked", name);
  }
  // Another model under the box.
  assert.equal(opencodeTakesInput(screen("home-default-model"), MODEL), false);
  assert.equal(opencodeInspectState(screen("home-default-model"), MODEL), "blocked");
  assert.equal(opencodeTakesInput(screen("styled-home-ready"), "openrouter/claude-haiku-4-5"), false);
  // No input box at all: nothing is typed, and the state is not this module's to say.
  for (const none of ["", null, "$ \n"]) { assert.equal(opencodeTakesInput(none, MODEL), false); assert.equal(opencodeInspectState(none, MODEL), null); }
  assert.equal(opencodeModelRow(screen("styled-home-ready")), "claude-haiku-4-5 anthropic");
});

// The controller with the tmux transport stood in, as test/launch-prompts.test.mjs has it.
function readiness(t, frames, snapshotCost = 0) {
  const home = join(realpathSync(mkdtempSync(join(tmpdir(), "oats-opencode-ready-"))), "home");
  mkdirSync(home);
  t.after(() => rmSync(join(home, ".."), { recursive: true, force: true }));
  const target = { socket: "/private/test.sock", windowId: "@4", paneId: "%7", pid: "42" };
  const io = { time: 0, sends: [], retained: [] };
  const controller = createLaunchPromptController({ home, startId: "start-test", screens: opencodeReadyScreens({ model: MODEL }),
    transport: {
      // As the tmux transport: a capture takes time, and one the bound cuts short throws tmux's timeout.
      snapshot: (tgt, timeout) => {
        if (timeout < snapshotCost) { io.time += timeout; throw new Error("spawnSync tmux ETIMEDOUT"); }
        io.time += snapshotCost;
        return { ...tgt, width: 120, height: 30, text: frames(io.time) };
      },
      send: (tgt, key) => { io.sends.push(key); return { status: "submitted" }; },
    },
    audit: (data) => ({ ok: true, row: { kind: "launch-prompt", data: { ...data } }, results: [{ path: join(home, "events.jsonl"), ok: true }] }),
    retainFrame: (input) => { io.retained.push([input.outcome, input.recognition]); return { ok: true }; },
    // (A real sleep can wake a moment early: then the last capture starts with a millisecond left.)
    now: () => io.time, sleep: (ms) => { io.time += snapshotCost ? ms * 0.98 : ms; } });
  return { io, result: controller.observeNew(target) };
}

test("an opencode start waits out opencode's default model and ends ready on the configured one, with no key sent", (t) => {
  // Longer than the settle window of an unknown screen: a loaded machine holds the first frame.
  const { io, result } = readiness(t, (time) => screen(time < 9000 ? "home-default-model" : "home-ready"));
  assert.equal(result.status, "completed", JSON.stringify(result));
  assert.deepEqual(result.answers, []);
  assert.deepEqual(io.sends, []);
  assert.ok(io.time >= 9000 && io.time < 10000, String(io.time));
  assert.deepEqual(io.retained, [["completed", "session-screen"]]);
});

test("an opencode that never shows the configured model ends blocked at the bound, saying what it showed, with no key sent", (t) => {
  // The second: the bound cuts the last capture short, as it does when a capture takes time.
  for (const cost of [0, 30]) {
    const { io, result } = readiness(t, () => screen("home-default-model"), cost);
    assert.equal(result.status, "blocked");
    assert.equal(neverSettled(result.reason), true, `${cost}: ${result.reason}`);
    assert.deepEqual(io.sends, []);
    assert.deepEqual(result.differed, { nearest: "opencode-ready", firstDifference: { index: 0, expected: "claude-haiku-4-5 anthropic", found: "Big Pickle OpenCode" } });
  }
});

test("before Enter, opencode's input box shows the paste on the agent's model: its words, or its count of lines", () => {
  const pointer = "Read TASK.md in this directory first: it is your briefing and your task.";
  const two = "Fixture mail is waiting.\nAnswer it.";
  const five = "aweb mail event received.\nfrom: fixture\nmessage_id: fixture-1\n\nAnswer with the single word PONG.";
  assert.equal(opencodeShowsPaste(screen("home-pasted"), MODEL, pointer), true, "a line the box wrapped");
  assert.equal(opencodeShowsPaste(screen("home-pasted-two-lines"), MODEL, two), true);
  assert.equal(opencodeShowsPaste(screen("home-pasted-lines"), MODEL, five), true);
  assert.equal(opencodeShowsPaste(screen("styled-home-pasted-lines"), MODEL, five), true);
  // The box as it was before the paste is not the paste: the placeholder, or a draft like it.
  assert.equal(opencodeShowsPaste(screen("styled-home-ready"), MODEL, five), false);
  assert.equal(opencodeShowsPaste(screen("styled-home-lookalike-draft"), MODEL, five), false);
  // Not this paste: other words, another count of lines, an empty box, another model.
  assert.equal(opencodeShowsPaste(screen("home-pasted"), MODEL, two), false);
  assert.equal(opencodeShowsPaste(screen("home-pasted-lines"), MODEL, two), false);
  assert.equal(opencodeShowsPaste(screen("home-pasted-lines"), MODEL, `${five}\nmore`), false);
  assert.equal(opencodeShowsPaste(screen("home-ready"), MODEL, pointer), false);
  assert.equal(opencodeShowsPaste(screen("session-after-first-message"), MODEL, pointer), false);
  assert.equal(opencodeShowsPaste(screen("home-pasted"), "openrouter/claude-haiku-4-5", pointer), false);
  assert.equal(opencodeShowsPaste(null, MODEL, pointer), false);
});

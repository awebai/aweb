import "../scripts/test-file-tmpdir.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CODEX_TASK_PROMPT, LAUNCH_HARNESSES, launchShellCommand, machineLaunchConfigsFile, parseLaunchCommand, planLaunch, renderLaunchCommand, renderLaunchRecipe, resolveModelPreference, resumeConversation } from "../lib/core.mjs";
import { tmuxActivity } from "../lib/turn-activity.mjs";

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
});

test("opencode starts as its terminal interface on a server of its own, with the task pointer submitted, and is re-rendered as written", () => {
  const home = "/tmp/it's home";
  const bare = renderLaunchRecipe(recipe({ env: { OPENCODE_PROVIDER_API_KEY: { fromFile: "/srv/login/opencode-token" } } }), { home, instance: "n" });
  assert.equal(bare, `OATS_INSTANCE='n' OATS_INSTANCE_HOME=${shq(home)} OPENCODE_PROVIDER_API_KEY="$OATS_LAUNCH_REF_OPENCODE_PROVIDER_API_KEY" '/usr/bin/true' --standalone --model 'anthropic/claude-sonnet-4-5' --prompt ${shq(CODEX_TASK_PROMPT)}`);
  const yolo = renderLaunchRecipe({ ...recipe({ yolo: true }), args: ["--agent", "build"], hooks: { launch: { opencode: "--print-logs" }, env: {}, contributions: [] } }, { home, instance: "n" });
  assert.equal(yolo, `OATS_INSTANCE='n' OATS_INSTANCE_HOME=${shq(home)} '/usr/bin/true' --standalone --model 'anthropic/claude-sonnet-4-5' --auto --prompt ${shq(CODEX_TASK_PROMPT)} '--agent' 'build' --print-logs`);
  for (const c of [bare, yolo]) assert.equal(renderLaunchCommand(parseLaunchCommand(c).tokens), c, "still a shape the kernel re-renders");
  assert.throws(() => renderLaunchRecipe(recipe(), { home, instance: "n", resume: { sessionId: "ses_1", prompt: "go on" } }), /opencode has no resume rendering/);
});

test("the command a pane runs gives opencode its model in its configuration, confined to that model's provider with the launch's one credential", () => {
  const command = renderLaunchRecipe(recipe({ model: "openrouter/anthropic/claude-sonnet-4-5" }), { home: base, instance: "n" });
  const shell = launchShellCommand(command, base, "opencode");
  const set = [...shell.matchAll(/ OPENCODE_CONFIG_CONTENT='([^']*)' /g)];
  assert.equal(set.length, 1, shell);
  assert.deepEqual(JSON.parse(set[0][1]), { model: "openrouter/anthropic/claude-sonnet-4-5", enabled_providers: ["openrouter"], provider: { openrouter: { options: { apiKey: "{env:OPENCODE_PROVIDER_API_KEY}" } } } });
  // opencode's terminal interface takes no model on its command line (2.6.7): what runs carries none.
  assert.equal(shell.includes("--model"), false, shell);
  assert.ok(shell.endsWith(`'/usr/bin/true' --standalone --prompt ${shq(CODEX_TASK_PROMPT)}`), shell);
  assert.equal(command.includes("--model 'openrouter/anthropic/claude-sonnet-4-5'"), true, "the recorded command names the model, as every harness's does");
  assert.ok(shell.indexOf("OPENCODE_CONFIG_CONTENT=") < shell.indexOf("'/usr/bin/true'"), "set for the harness, before it");
  // What is persisted never carries it: it is derived from the model the command runs.
  assert.equal(command.includes("OPENCODE_CONFIG_CONTENT"), false);
  assert.equal(launchShellCommand(renderLaunchRecipe({ ...recipe(), harness: "claude", model: null }, { home: base, instance: "n" }), base, "claude").includes("OPENCODE_CONFIG_CONTENT"), false);
  // A command with no model is never run: the same refusal as the launch's own check.
  assert.throws(() => launchShellCommand(renderLaunchRecipe(recipe({ model: null }), { home: base, instance: "n" }), base, "opencode"), (e) => e.code === "E_OPENCODE_MODEL_REQUIRED");
  for (const env of [{ OPENCODE_CONFIG_CONTENT: "{}" }]) assert.equal(refused(recipe({ env: { ...env, OPENCODE_PROVIDER_API_KEY: "fixture-key" } }))?.code, "E_LAUNCH_ENV_CONFLICT");
});

test("an opencode launch that names no model is refused: opencode would choose a provider nobody chose", () => {
  const key = join(base, "key"); writeFileSync(key, "fixture-key\n");
  const e = refused(recipe({ model: null, env: { OPENCODE_PROVIDER_API_KEY: { fromFile: key } } }));
  assert.equal(e?.code, "E_OPENCODE_MODEL_REQUIRED");
  assert.match(e.message, /Add --model <provider>\/<model> to this command/);
  assert.match(e.message, /nothing was started/);
  assert.equal(planLaunch({ home: base, instance: "fixture", meta: { launch: recipe({ model: null }) }, env: process.env, preview: true }).preflight.some((p) => p.code === "E_OPENCODE_MODEL_REQUIRED"), true);
});

test("an opencode launch whose model's provider has no credential is refused, never started on another provider", () => {
  const empty = join(base, "empty"); writeFileSync(empty, "\n");
  const said = (env) => {
    const e = refused(recipe({ env }), { ...process.env, EMPTY_SRC: "" });
    assert.equal(e?.code, "E_OPENCODE_CREDENTIAL_MISSING", JSON.stringify(env));
    assert.match(e.message, /no API key for anthropic, the provider of the model anthropic\/claude-sonnet-4-5, so nothing was started: it is never started on another provider\./);
    assert.equal(e.message.includes("fixture-key"), false);
    return e.message;
  };
  // Each says the one thing to do next: where no key is named, the file and the line to add.
  for (const env of [{}, { ANTHROPIC_API_KEY: "fixture-key" }]) {
    const message = said(env);
    assert.ok(message.includes(` add this line to ${machineLaunchConfigsFile()} `), message);
    assert.ok(message.endsWith("launch-configs: { opencode: { harness: opencode, default: true, env: { OPENCODE_PROVIDER_API_KEY: { fromFile: /absolute/path/to/the/key } } } }"), message);
  }
  assert.ok(said({ OPENCODE_PROVIDER_API_KEY: { fromFile: empty } }).includes(`The key file ${empty} is empty: put anthropic's API key in it`));
  assert.match(said({ OPENCODE_PROVIDER_API_KEY: { fromEnv: "EMPTY_SRC" } }), /OPENCODE_PROVIDER_API_KEY is set, and empty \(it is read from EMPTY_SRC\)/);
  assert.match(said({ OPENCODE_PROVIDER_API_KEY: "" }), /OPENCODE_PROVIDER_API_KEY is set, and empty: /);
  const key = join(base, "key"); writeFileSync(key, "fixture-key\n");
  for (const value of ["fixture-key", { fromFile: key }, { fromEnv: "SRC" }]) assert.equal(refused(recipe({ env: { OPENCODE_PROVIDER_API_KEY: value } }), { ...process.env, SRC: "fixture-key" }), null, JSON.stringify(value));
  const hooked = recipe(); hooked.hooks.env.OPENCODE_PROVIDER_API_KEY = "fixture-key";
  assert.equal(refused(hooked), null, "a capability may supply the credential");
});

test("a lost opencode session starts fresh, and its turn is not reported", () => {
  assert.deepEqual(resumeConversation(base, { harness: "opencode", createdAt: "2026-12-22T00:00:00Z" }), { harness: "opencode", reason: "resume-unproven" });
  assert.equal(tmuxActivity(base, { startedAt: "2026-12-22T00:00:00Z", harness: "opencode" }), null);
});

// The packaged standing edition as Claude Code starts it: it reads no aw
// configuration, the seat's pinned client runs the channel, its awakenings
// arrive as channel notifications, and the plugin's stdout carries MCP only.
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { afterEach, expect, test } from "vitest";
import { streamStateLine } from "@awebai/channel-core";
import { childEnvironment } from "../../channel/test/helpers/child_env.js";
import { launchPackagedMCPChild, type PackagedMCPChild } from "../../channel/test/helpers/packaged_mcp.js";
import { standingClient, type StandingClient, type StandingClientScript } from "../../channel-core/test/helpers/standing_client.js";

const standingRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const cleanups: (() => void)[] = [];
afterEach(() => { for (const cleanup of cleanups.splice(0)) cleanup(); });

/** An empty working directory: no ./.aw, and no aw identity in the environment. */
function workdir(): string {
  const dir = mkdtempSync(join(tmpdir(), "aweb-standing-plugin-"));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function client(script: StandingClientScript): StandingClient {
  const made = standingClient(script);
  cleanups.push(made.cleanup);
  return made;
}

async function launch(c: StandingClient, extra: NodeJS.ProcessEnv = {}): Promise<PackagedMCPChild & { stdoutLines: () => unknown[]; exited: Promise<{ code: number | null; signal: NodeJS.Signals | null }> }> {
  const launched = await launchPackagedMCPChild(standingRoot, workdir(), { AWEB_STANDING_IDENTITY_HOME: c.home, AWEB_STANDING_CLIENT: c.path, ...extra });
  cleanups.push(() => { launched.child.kill("SIGKILL"); });
  const lines: unknown[] = [];
  let buffer = "";
  launched.child.stdout.on("data", (chunk: string) => {
    buffer += chunk;
    const parts = buffer.split("\n");
    buffer = parts.pop() || "";
    for (const part of parts) if (part.trim()) lines.push(JSON.parse(part));
  });
  const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
    launched.child.once("exit", (code, signal) => resolve({ code, signal }));
  });
  return { ...launched, stdoutLines: () => lines, exited };
}

const mail = { kind: "mail", content: "hello from alice", deliveryIntent: "wake", meta: { type: "mail", message_id: "m-1", conversation_id: "c-1", from: "alice", trust_status: "verified" } };

test("a standing seat's mail arrives as a channel notification, and sending it marks nothing read", async () => {
  const c = client({ lines: [JSON.stringify(streamStateLine({ state: "connected" })), JSON.stringify(mail)], exit: "wait" });
  const plugin = await launch(c);
  expect(plugin.initialize.capabilities?.experimental).toHaveProperty("claude/channel");
  expect(plugin.initialize.instructions).toContain(`"$AWEB_STANDING_CLIENT" mail reply <message_id>`);
  const sent = () => plugin.stdoutLines().filter((line) => (line as { method?: string }).method === "notifications/claude/channel");
  await waitFor(() => sent().length > 0);
  const notifications = sent();
  expect(notifications).toEqual([{ jsonrpc: "2.0", method: "notifications/claude/channel", params: { content: mail.content, meta: mail.meta } }]);
  // stdout is MCP only: every line is a JSON-RPC message, none a channel line.
  for (const line of plugin.stdoutLines()) expect(line).toHaveProperty("jsonrpc", "2.0");

  // The host stops the plugin: the channel is stopped and reaped with it.
  plugin.child.kill("SIGTERM");
  await plugin.exited;
  await waitFor(() => c.calls().some((call) => call[0] === "signalled"));
  expect(c.calls()).toEqual([
    ["--identity-home", c.home, "channel", "stdio"],
    ["signalled", "SIGTERM"],
  ]);
});

/** Runs the plugin's prompt hook as hooks.json declares it, on one prompt Claude took. */
function tookPrompt(c: StandingClient, prompt: string): { status: number | null; stdout: string; stderr: string } {
  const [{ hooks: [hook] }] = JSON.parse(readFileSync(join(standingRoot, "hooks", "hooks.json"), "utf8")).hooks.UserPromptSubmit;
  return spawnSync("sh", ["-c", hook.command], {
    cwd: workdir(), encoding: "utf8", input: JSON.stringify({ hook_event_name: "UserPromptSubmit", prompt }),
    env: childEnvironment({ CLAUDE_PLUGIN_ROOT: standingRoot, AWEB_STANDING_IDENTITY_HOME: c.home, AWEB_STANDING_CLIENT: c.path }),
  });
}

// As Claude Code 2.1.334 writes a channel message into the prompt.
const taken = (meta: string, body = "hello", source = "plugin:aweb-channel-standing:aweb-channel-standing") => `<channel source="${source}" ${meta}>\n${body}\n</channel>`;

// Claude's own banner says of a plugin loaded from a directory that it is not installed.
test("a session opens with the plugin saying that it is loaded", () => {
  const [{ hooks: [hook] }] = JSON.parse(readFileSync(join(standingRoot, "hooks", "hooks.json"), "utf8")).hooks.SessionStart;
  const ran = spawnSync("sh", ["-c", hook.command], { cwd: workdir(), encoding: "utf8", input: "{}", env: childEnvironment({ CLAUDE_PLUGIN_ROOT: standingRoot }) });
  expect(ran).toMatchObject({ status: 0, stderr: "" });
  expect(JSON.parse(ran.stdout)).toEqual({ systemMessage: expect.stringMatching(/^aweb's mail plugin is loaded\. If Claude says it is "not installed"/) });
});

test("a mail Claude took is marked read with the pinned client", () => {
  const c = client({});
  const ran = tookPrompt(c, taken('type="mail" from="alice" message_id="m-1" trust_status="verified" subject="a &quot;b&quot; > c"'));
  expect(ran).toMatchObject({ status: 0, stdout: "", stderr: "" });
  expect(c.calls()).toEqual([["--identity-home", c.home, "mail", "ack", "--", "m-1"]]);
});

test("a chat Claude took is marked read with the pinned client", () => {
  const c = client({});
  expect(tookPrompt(c, taken('type="chat" from="alice" session_id="s-1" message_id="m-1"'))).toMatchObject({ status: 0, stdout: "", stderr: "" });
  expect(c.calls()).toEqual([["--identity-home", c.home, "chat", "read", "--session-id=s-1", "--message-id=m-1"]]);
});

test.each([
  ["a room's post", taken('type="room" from="alice" room_id="r-1" message_id="m-1"')],
  ["a chat that could not be decrypted", taken('type="chat" content_withheld="true" encrypted="true" decrypted="false" message_id="m-1" session_id="s-1"')],
  ["a mail that could not be decrypted", taken('type="mail" content_withheld="true" encrypted="true" decrypted="false" message_id="m-1"')],
  ["another plugin's message", taken('type="mail" message_id="m-1"', "hello", "plugin:aweb-channel:aweb-channel")],
  ["a message whose body holds a tag", taken('type="control" from="alice"', taken('type="mail" message_id="m-1"'))],
  ["a person's prompt", `look at ${taken('type="mail" message_id="m-1"')}`],
])("%s marks nothing read", (_, prompt) => {
  const c = client({});
  expect(tookPrompt(c, prompt)).toMatchObject({ status: 0, stdout: "", stderr: "" });
  expect(c.calls()).toEqual([]);
});

test("a mail that cannot be marked read leaves the prompt alone", () => {
  const c = client({ ackExit: 3 });
  expect(tookPrompt(c, taken('type="mail" message_id="m-1"'))).toMatchObject({ status: 0, stdout: "", stderr: "" });
  expect(c.calls()).toHaveLength(1);
});

test("the host stops the plugin while it cannot take a notification: the plugin still ends and reaps the channel", async () => {
  // Far beyond a pipe's buffer: with the host no longer reading, the
  // notification's write waits for a drain that never comes.
  const large = { ...mail, content: "x".repeat(4 * 1024 * 1024) };
  const c = client({ lines: [JSON.stringify(large)], linesDelayMs: 1_000, exit: "wait" });
  const plugin = await launch(c);
  plugin.child.stdout.pause();
  await waitFor(() => c.calls().length > 0);
  await new Promise((resolve) => setTimeout(resolve, 2_500));
  plugin.child.kill("SIGTERM");
  const exited = await Promise.race([
    plugin.exited,
    new Promise<"running">((resolve) => setTimeout(() => resolve("running"), 10_000)),
  ]);
  expect(exited).not.toBe("running");
  expect(c.calls()).toContainEqual(["signalled", "SIGTERM"]);
});

test("an unexpected end of the channel, a clean one included, ends the plugin with a failure naming it", async () => {
  const c = client({ stderr: "aweb: something went wrong\n", exit: 0 });
  const plugin = await launch(c);
  const { code } = await plugin.exited;
  expect(code).not.toBe(0);
  expect(plugin.stderr()).toMatch(/the standing channel \(.*channel stdio\) ended unexpectedly: exit code 0: aweb: something went wrong/);
});

test("in session delivery the plugin starts no stream: the pinned client is never run", async () => {
  const c = client({ exit: "wait" });
  const plugin = await launch(c, { AWEB_DELIVERY: "session" });
  expect(plugin.initialize.capabilities?.experimental).toBeUndefined();
  expect(plugin.initialize.instructions).toContain(`"$AWEB_STANDING_CLIENT" mail inbox`);
  await new Promise((resolve) => setTimeout(resolve, 500));
  expect(c.calls()).toEqual([]);
  plugin.child.kill("SIGTERM");
  await plugin.exited;
});

test("half a standing seat is refused before anything starts", async () => {
  const c = client({ exit: "wait" });
  const definitionArgs = [join(standingRoot, "dist", "index.js")];
  const child = spawn("node", definitionArgs, { cwd: workdir(), env: childEnvironment({ AWEB_STANDING_IDENTITY_HOME: c.home }), stdio: ["pipe", "pipe", "pipe"] });
  let stderr = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => { stderr += chunk; });
  const code = await new Promise<number | null>((resolve) => child.once("exit", resolve));
  expect(code).not.toBe(0);
  expect(stderr).toMatch(/AWEB_STANDING_IDENTITY_HOME is set without AWEB_STANDING_CLIENT/);
  expect(c.calls()).toEqual([]);
});

test("with no standing seat the edition refuses to start: it never serves the aw channel", async () => {
  const child = spawn("node", [join(standingRoot, "dist", "index.js")], { cwd: workdir(), env: childEnvironment({ AWEB_IDENTITY_HOME: "/nonexistent/.aw" }), stdio: ["pipe", "pipe", "pipe"] });
  let stderr = "";
  let stdout = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => { stderr += chunk; });
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => { stdout += chunk; });
  const code = await new Promise<number | null>((resolve) => child.once("exit", resolve));
  expect(code).not.toBe(0);
  expect(stderr).toMatch(/no standing seat: .*the aw channel is the aweb-channel plugin/);
  expect(stdout).toBe("");
});

test("the edition is its own plugin: its own package, plugin ID and MCP server, never the aw channel's", async () => {
  const read = (root: string, file: string) => JSON.parse(readFileSync(join(root, file), "utf8"));
  const legacyRoot = join(standingRoot, "..", "channel");
  expect(read(standingRoot, "package.json").name).toBe("@awebai/claude-channel-standing");
  expect(read(standingRoot, ".claude-plugin/plugin.json").name).toBe("aweb-channel-standing");
  expect(Object.keys(read(standingRoot, ".mcp.json").mcpServers)).toEqual(["aweb-channel-standing"]);
  expect(read(legacyRoot, "package.json").name).toBe("@awebai/claude-channel");
  expect(read(legacyRoot, ".claude-plugin/plugin.json").name).toBe("aweb-channel");
  expect(Object.keys(read(legacyRoot, ".mcp.json").mcpServers)).toEqual(["aweb-channel"]);
  const c = client({ lines: [], exit: "wait" });
  const plugin = await launch(c);
  expect(plugin.runtimeName).toBe("aweb-channel-standing");
  plugin.child.kill("SIGTERM");
  await plugin.exited;
});

async function waitFor(condition: () => boolean, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error("condition not met in time");
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

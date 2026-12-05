// The packaged plugin as Claude Code starts it, for a standing seat: the seat
// is selected before any aw configuration is read, the pinned client runs the
// channel, its awakenings arrive as channel notifications, and the plugin's
// stdout carries MCP only.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { afterEach, expect, test } from "vitest";
import { streamStateLine } from "@awebai/channel-core";
import { childEnvironment } from "./helpers/child_env.js";
import { launchPackagedMCPChild, type PackagedMCPChild } from "./helpers/packaged_mcp.js";
import { standingClient, type StandingClient, type StandingClientScript } from "./helpers/standing_client.js";

const channelRoot = dirname(dirname(fileURLToPath(import.meta.url)));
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
  const launched = await launchPackagedMCPChild(channelRoot, workdir(), { AWEB_STANDING_IDENTITY_HOME: c.home, AWEB_STANDING_CLIENT: c.path, ...extra });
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

test("a standing seat's mail arrives as a channel notification and that mail is acked with the pinned client after it", async () => {
  const c = client({ lines: [JSON.stringify(streamStateLine({ state: "connected" })), JSON.stringify(mail)], exit: "wait" });
  const plugin = await launch(c);
  expect(plugin.initialize.capabilities?.experimental).toHaveProperty("claude/channel");
  expect(plugin.initialize.instructions).toContain(`"$AWEB_STANDING_CLIENT" mail reply <message_id>`);
  await waitFor(() => c.calls().some((call) => call.includes("ack")));
  const notifications = plugin.stdoutLines().filter((line) => (line as { method?: string }).method === "notifications/claude/channel");
  expect(notifications).toEqual([{ jsonrpc: "2.0", method: "notifications/claude/channel", params: { content: mail.content, meta: mail.meta } }]);
  // stdout is MCP only: every line is a JSON-RPC message, none a channel line.
  for (const line of plugin.stdoutLines()) expect(line).toHaveProperty("jsonrpc", "2.0");
  expect(c.calls().slice(0, 2)).toEqual([
    ["--identity-home", c.home, "channel", "stdio"],
    ["--identity-home", c.home, "mail", "ack", "--", "m-1"],
  ]);

  // The host stops the plugin: the channel is stopped and reaped with it.
  plugin.child.kill("SIGTERM");
  await plugin.exited;
  await waitFor(() => c.calls().some((call) => call[0] === "signalled"));
  expect(c.calls().at(-1)).toEqual(["signalled", "SIGTERM"]);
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
  const definitionArgs = [join(channelRoot, "dist", "index.js")];
  const child = spawn("node", definitionArgs, { cwd: workdir(), env: childEnvironment({ AWEB_STANDING_IDENTITY_HOME: c.home }), stdio: ["pipe", "pipe", "pipe"] });
  let stderr = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => { stderr += chunk; });
  const code = await new Promise<number | null>((resolve) => child.once("exit", resolve));
  expect(code).not.toBe(0);
  expect(stderr).toMatch(/AWEB_STANDING_IDENTITY_HOME is set without AWEB_STANDING_CLIENT/);
  expect(c.calls()).toEqual([]);
});

async function waitFor(condition: () => boolean, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error("condition not met in time");
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

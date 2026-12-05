import assert from "node:assert/strict";
import test from "node:test";
import { chmodSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// The welcome store lives under HOME and is resolved at module load.
process.env.HOME = mkdtempSync(join(tmpdir(), "aweb-pi-session-home-"));
delete process.env.AWEB_DELIVERY;
const { default: awebPiExtension } = await import("../src/index.ts");

const STATUS = '{"selected_team":"backend:example.test","workspace":{"workspace_id":"w-1","alias":"bob"}}';

// A bound client whose first workspace status is held: it records its pid,
// ignores SIGTERM and answers only once released. Later readiness answers at
// once. Every invocation is logged with its pid.
function heldReadinessClient(dir: string): string {
  const path = join(dir, "aweb");
  writeFileSync(path, `#!/bin/sh
printf '%s %s\\n' "$$" "$*" >> '${join(dir, "invocations.log")}'
case "$1 $2" in
  "workspace status")
    if [ ! -f '${join(dir, "held.pid")}' ]; then
      trap '' TERM
      echo $$ > '${join(dir, "held.pid")}'
      while [ ! -f '${join(dir, "release")}' ]; do sleep 0.02; done
    fi
    echo '${STATUS}'
    ;;
  "channel stdio") cat > /dev/null ;;
esac
`);
  chmodSync(path, 0o755);
  return path;
}

interface Host {
  messages: Array<{ customType?: string }>;
  start(): Promise<unknown>;
  shutdown(): Promise<unknown>;
}

function host(dir: string): Host {
  const handlers = new Map<string, (event: unknown, ctx: unknown) => Promise<unknown>>();
  const messages: Host["messages"] = [];
  const pi = {
    on(event: string, handler: (event: unknown, ctx: unknown) => Promise<unknown>) { handlers.set(event, handler); },
    sendMessage(message: Host["messages"][number]) { messages.push(message); },
  };
  const ctx = { cwd: dir, hasUI: false };
  awebPiExtension(pi as never);
  return {
    messages,
    start: () => handlers.get("session_start")!({}, ctx),
    shutdown: () => handlers.get("session_shutdown")!({}, ctx),
  };
}

function setUp(): { dir: string; heldPid(): number | undefined; invocations(): string[]; release(): void } {
  const dir = mkdtempSync(join(tmpdir(), "aweb-pi-session-"));
  process.env.AWEB_STANDING_CLIENT = heldReadinessClient(dir);
  process.env.AWEB_STANDING_IDENTITY_HOME = join(dir, "seat");
  const pidFile = join(dir, "held.pid");
  const log = join(dir, "invocations.log");
  return {
    dir,
    heldPid: () => (existsSync(pidFile) && readFileSync(pidFile, "utf8").trim() ? Number(readFileSync(pidFile, "utf8")) : undefined),
    invocations: () => (existsSync(log) ? readFileSync(log, "utf8").split("\n").filter(Boolean) : []),
    release: () => writeFileSync(join(dir, "release"), ""),
  };
}

function alive(pid: number): boolean {
  try { process.kill(pid, 0); return true; } catch { return false; }
}

async function until(condition: () => boolean, what: string): Promise<void> {
  const deadline = Date.now() + 5_000;
  while (!condition()) {
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

const settle = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

test("shutdown during readiness reaps the readiness command, and nothing of that startup follows", async () => {
  const seat = setUp();
  const pi = host(seat.dir);
  const startup = pi.start();
  await until(() => seat.heldPid() !== undefined, "readiness to start");
  await pi.shutdown();
  assert.equal(alive(seat.heldPid()!), false, "the readiness command outlived shutdown");
  seat.release();
  await startup;
  await settle(200);
  assert.deepEqual(pi.messages, [], "the stopped startup sent a message");
  assert.deepEqual(seat.invocations().map((line) => line.split(" ").slice(1).join(" ")), ["workspace status --json"]);
});

test("a replacement session reaps the old readiness, and only the new session welcomes and opens a channel", async () => {
  const seat = setUp();
  const pi = host(seat.dir);
  const first = pi.start();
  await until(() => seat.heldPid() !== undefined, "the first readiness to start");
  const second = pi.start();
  await until(() => seat.invocations().some((line) => line.endsWith("channel stdio")), "the replacement's channel");
  assert.equal(alive(seat.heldPid()!), false, "the replaced readiness is still running");
  seat.release();
  await Promise.all([first, second]);
  await settle(200);
  const commands = seat.invocations().map((line) => line.split(" ").slice(1).join(" "));
  assert.deepEqual(commands, ["workspace status --json", "workspace status --json", "channel stdio"]);
  assert.equal(pi.messages.filter((message) => message.customType === "aweb-welcome").length, 1);
  assert.equal(pi.messages.filter((message) => message.customType === "aweb-channel-status").length, 0);
  await pi.shutdown();
});

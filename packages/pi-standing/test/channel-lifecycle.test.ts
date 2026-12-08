import assert from "node:assert/strict";
import test from "node:test";
import { chmodSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ChannelAwakening } from "@awebai/channel-core";
import { runClient, runStandingChannel, type StandingClient } from "../src/standing_client.ts";

// A bound client whose commands can resist SIGTERM: each records its pid and
// the selected seat, so the test can prove what ran and that it was reaped.
function stubClient(dir: string, behaviour: Record<string, string>): StandingClient {
  const command = join(dir, "aweb");
  writeFileSync(command, `#!/bin/sh
printf '%s %s\\n' "$*" "$AWEB_STANDING_IDENTITY_HOME" >> '${join(dir, "invocations.log")}'
resist() { trap '' TERM; echo $$ > "$1"; while :; do sleep 0.05; done; }
case "$1 $2" in
  "channel stdio") ${behaviour.stdio ?? "cat > /dev/null"} ;;
  "mail ack") ${behaviour.ack ?? ":"} ;;
  "workspace status") ${behaviour.status ?? ":"} ;;
esac
`);
  chmodSync(command, 0o755);
  return { command, taught: `'${command}'`, identityHome: join(dir, "seat") };
}

const MAIL = JSON.stringify({
  kind: "mail", content: "body", deliveryIntent: "wake",
  meta: { type: "mail", message_id: "m-1", trust_status: "verified" },
});

function alive(pidFile: string): boolean {
  const pid = Number(readFileSync(pidFile, "utf8"));
  try { process.kill(pid, 0); return true; } catch { return false; }
}

async function until(condition: () => boolean, what: string): Promise<void> {
  const deadline = Date.now() + 5_000;
  while (!condition()) {
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

function invocations(dir: string): string[] {
  const path = join(dir, "invocations.log");
  return existsSync(path) ? readFileSync(path, "utf8").split("\n").filter(Boolean) : [];
}

function channel(client: StandingClient, dir: string, signal: AbortSignal, present: (a: ChannelAwakening) => Promise<void>) {
  const reports: string[] = [];
  const done = runStandingChannel({
    client, cwd: dir, signal, present, graceMs: 100,
    report: (message) => reports.push(message), log: () => {},
  });
  return { done, reports };
}

test("a command that resists SIGTERM is killed, and its timeout settles only after it is reaped", async () => {
  const dir = mkdtempSync(join(tmpdir(), "aweb-pi-lifecycle-"));
  const pid = join(dir, "status.pid");
  const client = stubClient(dir, { status: `resist '${pid}'` });
  await assert.rejects(
    runClient(client, ["workspace", "status", "--json"], dir, { timeoutMs: 200, graceMs: 100 }),
    /timed out after 200ms/,
  );
  assert.equal(alive(pid), false);
});

test("every client command runs under the seat retained with the client, not the process's current one", async () => {
  const dir = mkdtempSync(join(tmpdir(), "aweb-pi-lifecycle-"));
  const client = stubClient(dir, {});
  const saved = process.env.AWEB_STANDING_IDENTITY_HOME;
  process.env.AWEB_STANDING_IDENTITY_HOME = join(dir, "another-seat");
  try {
    await runClient(client, ["mail", "ack", "m-1"], dir);
  } finally {
    if (saved === undefined) delete process.env.AWEB_STANDING_IDENTITY_HOME;
    else process.env.AWEB_STANDING_IDENTITY_HOME = saved;
  }
  assert.deepEqual(invocations(dir), [`mail ack m-1 ${client.identityHome}`]);
});

test("host stop cancels a running ack that resists SIGTERM and settles only after it is reaped", async () => {
  const dir = mkdtempSync(join(tmpdir(), "aweb-pi-lifecycle-"));
  const pid = join(dir, "ack.pid");
  const client = stubClient(dir, { stdio: `echo '${MAIL}'; cat > /dev/null`, ack: `resist '${pid}'` });
  const stop = new AbortController();
  const { done } = channel(client, dir, stop.signal, async () => {});
  await until(() => existsSync(pid) && readFileSync(pid, "utf8").trim() !== "", "the ack to start");
  stop.abort();
  await done;
  assert.equal(alive(pid), false);
});

test("a channel that ignores the end of its input is stopped with bounded escalation", async () => {
  const dir = mkdtempSync(join(tmpdir(), "aweb-pi-lifecycle-"));
  const pid = join(dir, "stdio.pid");
  const client = stubClient(dir, { stdio: `resist '${pid}'` });
  const stop = new AbortController();
  const { done } = channel(client, dir, stop.signal, async () => {});
  await until(() => existsSync(pid) && readFileSync(pid, "utf8").trim() !== "", "channel stdio to start");
  const started = Date.now();
  stop.abort();
  await done;
  assert.equal(alive(pid), false);
  assert.ok(Date.now() - started < 2_000, `stop took ${Date.now() - started}ms`);
});

test("an unexpected channel exit cancels a running ack and rejects only after it is reaped", async () => {
  const dir = mkdtempSync(join(tmpdir(), "aweb-pi-lifecycle-"));
  const pid = join(dir, "ack.pid");
  const client = stubClient(dir, {
    stdio: `echo '${MAIL}'; while [ ! -s '${pid}' ]; do sleep 0.02; done; exit 3`,
    ack: `resist '${pid}'`,
  });
  const { done } = channel(client, dir, new AbortController().signal, async () => {});
  await assert.rejects(done, /channel stdio exited \(exit 3\)/);
  assert.equal(alive(pid), false);
});

test("a presentation still pending when the channel exits starts no ack", async () => {
  const dir = mkdtempSync(join(tmpdir(), "aweb-pi-lifecycle-"));
  const client = stubClient(dir, { stdio: `echo '${MAIL}'; exit 3` });
  let accept: () => void = () => {};
  const { done } = channel(client, dir, new AbortController().signal, () => new Promise<void>((resolve) => { accept = resolve; }));
  await assert.rejects(done, /exited \(exit 3\)/);
  accept();
  await new Promise((resolve) => setTimeout(resolve, 200));
  assert.deepEqual(invocations(dir).filter((line) => line.startsWith("mail ack")), []);
});

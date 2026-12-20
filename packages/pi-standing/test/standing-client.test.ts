import assert from "node:assert/strict";
import test from "node:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";

// The extension resolves its welcome store under HOME at module load, so a
// fake HOME must be in place before the module under test is imported.
const testHome = mkdtempSync(join(tmpdir(), "aweb-pi-standing-home-"));
process.env.HOME = testHome;
delete process.env.AWEB_IDENTITY_HOME;
delete process.env.AWEB_DELIVERY;

const {
  default: awebPiExtension,
  PI_EXTERNAL_DELIVERY_NOTICE,
} = await import("../src/index.ts");

// The client process the seat's launch names in AWEB_STANDING_CLIENT. It
// records every invocation and answers the three commands Pi runs:
// workspace status, channel stdio and mail ack. The real aweb client is
// exercised by the server's Pi runtime cases.
function writeStubClient(dir: string): string {
  const path = join(dir, "aweb client");
  writeFileSync(path, `#!/bin/sh
printf '%s\\n' "$*" >> "$STUB_LOG"
case "$1 $2" in
  "workspace status")
    if [ -n "$STUB_STATUS_FAIL" ]; then echo "$STUB_STATUS_FAIL" >&2; exit 1; fi
    echo '{"selected_team":"backend:example.test","workspace":{"workspace_id":"w-1","alias":"bob"},"context_kind":"","team":[],"team_has_more":false,"team_limit":50}'
    ;;
  "channel stdio")
    printf 'seat=%s\\n' "$AWEB_STANDING_IDENTITY_HOME" >> "$STUB_LOG"
    echo "stdio diagnostic: stream reconnected" >&2
    if [ -n "$STUB_RELEASE" ]; then while [ ! -f "$STUB_RELEASE" ]; do sleep 0.02; done; fi
    [ -f "$STUB_LINES" ] && cat "$STUB_LINES"
    if [ -n "$STUB_STDIO_EXIT" ]; then exit "$STUB_STDIO_EXIT"; fi
    cat > /dev/null
    ;;
  "mail ack") ;;
  *) exit 2 ;;
esac
`);
  chmodSync(path, 0o755);
  return path;
}

interface Harness {
  client: string;
  messages: Array<{ customType?: string; content?: string; details?: Record<string, unknown> }>;
  statuses: string[];
  notices: string[];
  warnings: string[];
  invocations(): string[];
  awInvoked(): boolean;
  /** Pi's own turn events, as the session raises them. */
  turn(event: "turn_start" | "turn_end"): void;
  /** Lets a held channel stdio write its lines. */
  release(): void;
  close(): Promise<void>;
}

interface Options {
  client?: string | null;
  /** The seat the launch names; null leaves it unset. */
  home?: string | null;
  /** A standing home the client could pick from the working directory by default. */
  defaultHome?: boolean;
  lines?: unknown[];
  rawLines?: string[];
  statusFail?: string;
  stdioExit?: number;
  delivery?: string;
  held?: boolean;
  sendMessage?: (message: unknown, options: unknown) => unknown;
}

async function startSession(options: Options = {}): Promise<Harness> {
  const dir = mkdtempSync(join(tmpdir(), "aweb-pi-standing-"));
  const client = writeStubClient(dir);
  const log = join(dir, "invocations.log");
  writeFileSync(log, "");
  const linesPath = join(dir, "lines.jsonl");
  const lines = [
    ...(options.lines ?? []).map((line) => JSON.stringify(line)),
    ...(options.rawLines ?? []),
  ];
  writeFileSync(linesPath, lines.map((line) => `${line}\n`).join(""));

  // A frozen aw first on PATH must never be run.
  const awDir = mkdtempSync(join(tmpdir(), "aweb-pi-frozen-aw-"));
  const awMarker = join(awDir, "ran");
  writeFileSync(join(awDir, "aw"), `#!/bin/sh\ntouch '${awMarker}'\nexit 0\n`);
  chmodSync(join(awDir, "aw"), 0o755);

  const saved = { ...process.env };
  process.env.PATH = `${awDir}${delimiter}${saved.PATH || ""}`;
  process.env.STUB_LOG = log;
  process.env.STUB_LINES = linesPath;
  if (options.home === null) delete process.env.AWEB_STANDING_IDENTITY_HOME;
  else process.env.AWEB_STANDING_IDENTITY_HOME = options.home ?? join(dir, "seat");
  if (options.defaultHome) mkdirSync(join(dir, ".aweb-standing"));
  if (options.client === null) delete process.env.AWEB_STANDING_CLIENT;
  else process.env.AWEB_STANDING_CLIENT = options.client ?? client;
  if (options.statusFail) process.env.STUB_STATUS_FAIL = options.statusFail;
  else delete process.env.STUB_STATUS_FAIL;
  if (options.stdioExit !== undefined) process.env.STUB_STDIO_EXIT = String(options.stdioExit);
  else delete process.env.STUB_STDIO_EXIT;
  const release = join(dir, "release");
  if (options.held) process.env.STUB_RELEASE = release;
  else delete process.env.STUB_RELEASE;
  if (options.delivery) process.env.AWEB_DELIVERY = options.delivery;
  else delete process.env.AWEB_DELIVERY;

  const messages: Harness["messages"] = [];
  const statuses: string[] = [];
  const notices: string[] = [];
  const warnings: string[] = [];
  const originalWarn = console.warn;
  console.warn = (...args: unknown[]) => { warnings.push(args.map(String).join(" ")); };
  const handlers = new Map<string, (event: unknown, ctx: unknown) => unknown>();
  const pi = {
    on(event: string, handler: (event: unknown, ctx: unknown) => unknown) { handlers.set(event, handler); },
    sendMessage(message: Harness["messages"][number], sendOptions: unknown) {
      messages.push(message);
      return options.sendMessage?.(message, sendOptions);
    },
  };
  const ctx = {
    cwd: dir,
    hasUI: true,
    ui: {
      theme: { fg: (_role: string, text: string) => text },
      setStatus: (_key: string, value: string) => { statuses.push(value); },
      notify: (message: string) => { notices.push(message); },
    },
  };
  awebPiExtension(pi as never);
  await handlers.get("session_start")!({}, ctx);

  let closed = false;
  return {
    client,
    messages,
    statuses,
    notices,
    warnings,
    invocations: () => readFileSync(log, "utf8").split("\n").filter(Boolean),
    awInvoked: () => existsSync(awMarker),
    turn: (event) => { handlers.get(event)?.({}, ctx); },
    release: () => writeFileSync(release, ""),
    close: async () => {
      if (closed) return;
      closed = true;
      await handlers.get("session_shutdown")?.({}, ctx);
      console.warn = originalWarn;
      for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
      Object.assign(process.env, saved);
    },
  };
}

async function until(condition: () => boolean, what: string): Promise<void> {
  const deadline = Date.now() + 5_000;
  while (!condition()) {
    if (Date.now() > deadline) assert.fail(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

function settle(ms: number): Promise<void> {
  return new Promise((resolve) => { setTimeout(resolve, ms); });
}

function mail(id: string, meta: Record<string, string> = {}) {
  return {
    kind: "mail",
    content: "body text",
    deliveryIntent: "wake",
    meta: { type: "mail", from: "alice", message_id: id, conversation_id: "c-1", trust_status: "verified", ...meta },
  };
}

const notReady = (harness: Harness) =>
  harness.messages.filter((message) => message.customType === "aweb-channel-status" && String(message.content).includes("not ready"));

test("without AWEB_STANDING_CLIENT Pi reports the seat not ready and runs no client, frozen aw included", async () => {
  const harness = await startSession({ client: null });
  try {
    assert.equal(notReady(harness).length, 1);
    assert.match(String(notReady(harness)[0].content), /AWEB_STANDING_CLIENT is not set/);
    assert.deepEqual(harness.invocations(), []);
    assert.equal(harness.awInvoked(), false);
  } finally { await harness.close(); }
});

test("a relative AWEB_STANDING_CLIENT is refused and never run", async () => {
  const harness = await startSession({ client: "aweb" });
  try {
    assert.match(String(notReady(harness)[0]?.content), /AWEB_STANDING_CLIENT must be an absolute path/);
    assert.deepEqual(harness.invocations(), []);
    assert.equal(harness.awInvoked(), false);
  } finally { await harness.close(); }
});

test("an AWEB_STANDING_CLIENT that is not an executable file is refused", async () => {
  const missing = join(tmpdir(), "no-such-dir-for-aweb-pi", "aweb");
  const harness = await startSession({ client: missing });
  try {
    assert.match(String(notReady(harness)[0]?.content), /is not an executable file/);
    assert.equal(harness.awInvoked(), false);
  } finally { await harness.close(); }
});

test("without AWEB_STANDING_IDENTITY_HOME Pi runs no client, even when a default home is at hand", async () => {
  const harness = await startSession({ home: null, defaultHome: true });
  try {
    assert.equal(notReady(harness).length, 1);
    assert.match(String(notReady(harness)[0].content), /AWEB_STANDING_IDENTITY_HOME is not set/);
    await settle(100);
    assert.deepEqual(harness.invocations(), []);
    assert.equal(harness.messages.some((message) => message.customType === "aweb-welcome"), false);
  } finally { await harness.close(); }
});

test("a relative AWEB_STANDING_IDENTITY_HOME is refused and no client runs", async () => {
  const harness = await startSession({ home: "seat" });
  try {
    assert.match(String(notReady(harness)[0]?.content), /AWEB_STANDING_IDENTITY_HOME must be an absolute path/);
    await settle(100);
    assert.deepEqual(harness.invocations(), []);
  } finally { await harness.close(); }
});

test("typed records are never awakenings: no presentation and no ack, even when shaped like mail", async () => {
  const harness = await startSession({
    lines: [
      { ...mail("m-typed"), type: "unknown_record" },
      { type: "stream_state", state: "bogus" },
      { type: "stream_state", state: "connected" },
      { type: null, ...mail("m-null-type") },
      mail("m-after"),
    ],
  });
  try {
    await until(() => harness.invocations().includes("mail ack m-after"), "the untyped mail's ack");
    await settle(100);
    const presented = harness.messages
      .filter((message) => message.customType === "aweb-channel")
      .map((message) => message.details?.message_id);
    assert.deepEqual(presented, ["m-after"]);
    assert.deepEqual(harness.invocations().filter((line) => line.startsWith("mail ack")), ["mail ack m-after"]);
  } finally { await harness.close(); }
});

test("a failing workspace status is reported with the client's own words and opens no channel", async () => {
  const harness = await startSession({ statusFail: "identity_home_not_standing: no standing home here" });
  try {
    assert.equal(notReady(harness).length, 1);
    assert.match(String(notReady(harness)[0].content), /identity_home_not_standing: no standing home here/);
    assert.deepEqual(harness.invocations(), ["workspace status --json"]);
    assert.equal(harness.awInvoked(), false);
  } finally { await harness.close(); }
});

test("a ready seat welcomes with the alias and team from workspace status and opens channel stdio under the inherited seat", async () => {
  const harness = await startSession();
  try {
    await until(() => harness.invocations().some((line) => line.startsWith("seat=")), "channel stdio");
    assert.deepEqual(harness.invocations().slice(0, 2), ["workspace status --json", "channel stdio"]);
    assert.equal(harness.invocations()[2], `seat=${process.env.AWEB_STANDING_IDENTITY_HOME}`);
    await until(() => harness.messages.some((message) => message.customType === "aweb-welcome"), "welcome");
    const welcome = harness.messages.find((message) => message.customType === "aweb-welcome")!;
    assert.match(String(welcome.content), /connected as bob in team backend:example\.test/);
    const quoted = `'${harness.client}'`;
    assert.ok(String(welcome.content).includes(`${quoted} mail inbox`), String(welcome.content));
    assert.doesNotMatch(String(welcome.content), /`aw /);
    // The aw skills package and tutorial teach the frozen client, not this seat's.
    assert.doesNotMatch(String(welcome.content), /claude-skills|@latest|cli-tutorial/);
    assert.equal(harness.awInvoked(), false);
  } finally { await harness.close(); }
});

test("session delivery welcomes but opens no channel stdio", async () => {
  const harness = await startSession({ delivery: "session" });
  try {
    await settle(200);
    assert.deepEqual(harness.invocations(), ["workspace status --json"]);
    assert.ok(harness.messages.some((message) => message.content === PI_EXTERNAL_DELIVERY_NOTICE));
    await until(() => harness.messages.some((message) => message.customType === "aweb-welcome"), "welcome");
  } finally { await harness.close(); }
});

test("an unknown AWEB_DELIVERY warns once and still opens channel stdio", async () => {
  const harness = await startSession({ delivery: "external" });
  try {
    await until(() => harness.invocations().includes("channel stdio"), "channel stdio");
    const warnings = harness.messages.filter((message) => String(message.content).includes("AWEB_DELIVERY"));
    assert.equal(warnings.length, 1);
    assert.match(String(warnings[0].content), /external/);
  } finally { await harness.close(); }
});

test("a delivered mail teaches the bound client and is acknowledged through it once Pi accepts it", async () => {
  const harness = await startSession({ lines: [mail("m-1")] });
  try {
    await until(() => harness.invocations().includes("mail ack m-1"), "mail ack");
    const presented = harness.messages.find((message) => message.customType === "aweb-channel")!;
    assert.equal(presented.details?.message_id, "m-1");
    assert.ok(String(presented.content).includes(`'${harness.client}' mail reply <message_id> --body-file <file>`), String(presented.content));
    assert.equal(harness.invocations().filter((line) => line === "mail ack m-1").length, 1);
  } finally { await harness.close(); }
});

test("chat and undecryptable mail are presented but never acknowledged by Pi", async () => {
  const chat = { kind: "chat", content: "hi", deliveryIntent: "wake", meta: { type: "chat", message_id: "c-9", session_id: "s-1" } };
  const sealed = mail("m-2", { decrypted: "false" });
  const harness = await startSession({ lines: [chat, sealed, mail("m-3")] });
  try {
    await until(() => harness.invocations().includes("mail ack m-3"), "the following mail's ack");
    assert.equal(harness.messages.filter((message) => message.customType === "aweb-channel").length, 3);
    assert.deepEqual(harness.invocations().filter((line) => line.startsWith("mail ack")), ["mail ack m-3"]);
  } finally { await harness.close(); }
});

test("an untyped stdout line that is not an awakening is reported, not presented or acknowledged", async () => {
  const harness = await startSession({
    rawLines: ['{"type":"stream_state","state":"connected"}', "not json", '{"kind":"mail","content":"x","deliveryIntent":"wake","meta":{"n":1}}'],
    lines: [mail("m-4")],
  });
  try {
    await until(() => harness.invocations().includes("mail ack m-4"), "the valid mail's ack");
    assert.equal(harness.messages.filter((message) => message.customType === "aweb-channel").length, 1);
    // The typed record is the stream's own and is not reported; the two untyped lines are.
    assert.equal(harness.notices.filter((notice) => notice.startsWith("aweb channel sent a line that is not an awakening")).length, 2);
  } finally { await harness.close(); }
});

test("a mail whose presentation fails is not acknowledged", async () => {
  const harness = await startSession({
    lines: [mail("m-5")],
    sendMessage: (message) => (message as { customType?: string }).customType === "aweb-channel"
      ? Promise.reject(new Error("pi refused the injection"))
      : undefined,
  });
  try {
    await until(() => harness.messages.some((message) => message.customType === "aweb-channel"), "presentation attempt");
    await settle(200);
    assert.deepEqual(harness.invocations().filter((line) => line.startsWith("mail ack")), []);
  } finally { await harness.close(); }
});

test("mid-turn mail is a follow-up and is acknowledged only after Pi accepts it", async () => {
  let accept: (() => void) | undefined;
  let deliveredAs: unknown;
  const harness = await startSession({
    held: true,
    lines: [mail("m-7")],
    sendMessage: (message, sendOptions) => {
      if ((message as { customType?: string }).customType !== "aweb-channel") return undefined;
      deliveredAs = sendOptions;
      return new Promise<void>((resolve) => { accept = resolve; });
    },
  });
  try {
    harness.turn("turn_start");
    harness.release();
    await until(() => accept !== undefined, "pending follow-up");
    assert.deepEqual(deliveredAs, { deliverAs: "followUp" });
    await settle(200);
    assert.deepEqual(harness.invocations().filter((line) => line.startsWith("mail ack")), []);
    accept!();
    await until(() => harness.invocations().includes("mail ack m-7"), "ack after acceptance");
  } finally {
    harness.turn("turn_end");
    accept?.();
    await harness.close();
  }
});

test("a session that shuts down before Pi accepts a mail never acknowledges it", async () => {
  let accept: (() => void) | undefined;
  const harness = await startSession({
    lines: [mail("m-6")],
    sendMessage: (message) => (message as { customType?: string }).customType === "aweb-channel"
      ? new Promise<void>((resolve) => { accept = resolve; })
      : undefined,
  });
  await until(() => accept !== undefined, "pending presentation");
  await harness.close();
  accept!();
  await settle(200);
  assert.deepEqual(harness.invocations().filter((line) => line.startsWith("mail ack")), []);
});

test("the client's stderr reaches Pi's log, and a stopped channel tells the operator without a model turn", async () => {
  const harness = await startSession({ stdioExit: 3 });
  try {
    await until(() => harness.statuses.some((value) => value.includes("aweb disconnected")), "disconnected status");
    assert.ok(harness.warnings.some((line) => line.includes("stdio diagnostic: stream reconnected")), JSON.stringify(harness.warnings));
    assert.ok(harness.notices.some((notice) => notice.startsWith("aweb channel stopped:")), JSON.stringify(harness.notices));
    assert.equal(harness.messages.filter((message) => String(message.content).startsWith("aweb channel stopped:")).length, 0);
  } finally { await harness.close(); }
});

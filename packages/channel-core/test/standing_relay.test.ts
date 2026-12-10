import { afterEach, describe, expect, test } from "vitest";
import { eventStreamRefusedAwakening, runStandingRelay, selectStandingSeat, standingChannelInstructions, streamStateLine, type ChannelAwakening } from "../src/index.js";
import { standingClient, type StandingClient, type StandingClientScript } from "./helpers/standing_client.js";

const clients: StandingClient[] = [];
afterEach(() => { for (const client of clients.splice(0)) client.cleanup(); });

function client(script: StandingClientScript): StandingClient {
  const made = standingClient(script);
  clients.push(made);
  return made;
}

const mail = (id: string, extra: Record<string, string> = {}): ChannelAwakening => ({
  kind: "mail", content: `body ${id}`, deliveryIntent: "wake", meta: { type: "mail", message_id: id, from: "alice", ...extra },
});
const line = (value: unknown) => JSON.stringify(value);

/** Runs the relay over a stand-in client, recording what Claude is sent and what is logged. */
async function relay(c: StandingClient, options: { notify?: (awakening: ChannelAwakening) => Promise<void>; signal?: AbortSignal; logs?: string[] } = {}) {
  const presented: ChannelAwakening[] = [];
  const logs: string[] = options.logs ?? [];
  const order: string[] = [];
  const result = runStandingRelay({
    seat: { identityHome: c.home, client: c.path },
    notify: options.notify ?? (async (awakening) => { presented.push(awakening); order.push(`notify ${awakening.meta.message_id ?? awakening.kind}`); }),
    signal: options.signal ?? new AbortController().signal,
    log: (message) => logs.push(message),
  }).then(() => null, (error: Error) => error);
  return { presented, logs, order, error: await result };
}

describe("selecting the standing seat", () => {
  test("no standing variable: the legacy channel, unchanged", () => {
    expect(selectStandingSeat({ AWEB_IDENTITY_HOME: "/x/.aw" })).toBeNull();
  });

  test("both variables, absolute: the pinned client and the seat home", () => {
    expect(selectStandingSeat({ AWEB_STANDING_IDENTITY_HOME: "/seat", AWEB_STANDING_CLIENT: "/bin/aweb", AWEB_IDENTITY_HOME: "/x/.aw" }))
      .toEqual({ identityHome: "/seat", client: "/bin/aweb" });
  });

  test("one without the other, or a relative path, is refused: no fallback to aw or ./.aw", () => {
    expect(() => selectStandingSeat({ AWEB_STANDING_IDENTITY_HOME: "/seat" })).toThrow(/AWEB_STANDING_CLIENT/);
    expect(() => selectStandingSeat({ AWEB_STANDING_CLIENT: "/bin/aweb" })).toThrow(/AWEB_STANDING_IDENTITY_HOME/);
    expect(() => selectStandingSeat({ AWEB_STANDING_IDENTITY_HOME: "seat", AWEB_STANDING_CLIENT: "/bin/aweb" })).toThrow(/absolute/);
    expect(() => selectStandingSeat({ AWEB_STANDING_IDENTITY_HOME: "/seat", AWEB_STANDING_CLIENT: "aweb" })).toThrow(/absolute/);
  });

  test("the instructions name the pinned client, never aw", () => {
    const text = standingChannelInstructions();
    expect(text).toContain(`"$AWEB_STANDING_CLIENT" mail reply <message_id>`);
    expect(text).not.toMatch(/(^|[\s:(])aw (mail|chat|CLI)/);
  });
});

describe("the standing relay", () => {
  test("runs the pinned client's channel for the seat home, presents each awakening and marks no mail read: the plugin's hook does", async () => {
    const c = client({ lines: [line(mail("m1")), line({ kind: "chat", content: "hi", deliveryIntent: "wake", meta: { type: "chat", session_id: "s1" } }), line(mail("m2")), "the last line"], exit: "wait" });
    const abort = new AbortController();
    const logs: string[] = [];
    const run = relay(c, { signal: abort.signal, logs });
    await waitFor(() => c.calls().length > 0 && logs.length > 0);
    abort.abort();
    const { presented, error } = await run;
    expect(error).toBeNull();
    expect(presented.map((a) => a.meta.message_id ?? a.meta.session_id)).toEqual(["m1", "s1", "m2"]);
    expect(c.calls()).toEqual([
      ["--identity-home", c.home, "channel", "stdio"],
      ["signalled", "SIGTERM"],
    ]);
    expect(c.chatRead()).toBe("manual");
  });

  test("a failed presentation is reported and the relay goes on", async () => {
    const c = client({ lines: [line(mail("m1")), line(mail("m2"))], exit: "wait" });
    const abort = new AbortController();
    const seen: string[] = [];
    const run = relay(c, {
      signal: abort.signal,
      notify: async (awakening) => {
        seen.push(awakening.meta.message_id);
        if (awakening.meta.message_id === "m1") throw new Error("transport closed");
      },
    });
    await waitFor(() => seen.length === 2);
    abort.abort();
    const { logs, error } = await run;
    expect(error).toBeNull();
    expect(seen).toEqual(["m1", "m2"]);
    expect(logs.join("\n")).toMatch(/could not present .*m1/);
  });

  test("a stream state is operator status: logged, never presented, never a second refusal notice", async () => {
    const refused = { state: "refused" as const, cause: "403", nextAttemptAt: Date.parse("2026-12-05T10:30:00Z"), startsEpisode: true as const };
    const c = client({
      lines: [line(streamStateLine({ state: "connected" })), line(streamStateLine(refused)), line(eventStreamRefusedAwakening(refused)), line(streamStateLine({ state: "disconnected", cause: "connection refused", retryInMs: 2000 }))],
      exit: "wait",
    });
    const abort = new AbortController();
    const run = relay(c, { signal: abort.signal });
    await waitFor(() => c.calls().length === 1);
    await new Promise((resolve) => setTimeout(resolve, 300));
    abort.abort();
    const { presented, logs } = await run;
    expect(presented.map((a) => a.meta.notice)).toEqual(["event_stream_refused"]);
    expect(logs).toContain("aweb: event stream refused: 403, next try " + localTime(refused.nextAttemptAt));
    expect(logs).toContain("aweb: event stream disconnected (connection refused) — retrying in 2s");
  });

  test("an unknown typed line or a malformed line is never presented", async () => {
    const c = client({ lines: [line({ ...mail("m9"), type: "mail" }), line({ type: "presence" }), "not json", line({ kind: "mail", content: "x", meta: { message_id: 7 }, deliveryIntent: "wake" })], exit: "wait" });
    const abort = new AbortController();
    const run = relay(c, { signal: abort.signal });
    await waitFor(() => c.calls().length === 1);
    await new Promise((resolve) => setTimeout(resolve, 300));
    abort.abort();
    const { presented, logs } = await run;
    expect(presented).toEqual([]);
    expect(logs.filter((message) => message.includes("ignored a line"))).toHaveLength(4);
  });

  test("an unexpected clean exit of the channel is a failure, with its code and a bounded, sanitized diagnostic", async () => {
    const c = client({ lines: [line(mail("m1"))], stderr: `first line\n\u001b[31m${"x".repeat(2000)}\u0007\n`, exit: 0 });
    const { error, presented } = await relay(c);
    expect(presented).toHaveLength(1);
    expect(error?.message).toMatch(/^the standing channel \(.*aweb channel stdio\) ended unexpectedly: exit code 0: x+…$/);
    expect(error!.message.length).toBeLessThan(500);
    expect(error!.message).not.toMatch(/[\u0000-\u001f\u007f]/);
  });

  test("a channel ended by a signal is a failure naming the signal", async () => {
    const c = client({ exit: "SIGKILL" });
    const { error } = await relay(c);
    expect(error?.message).toMatch(/ended unexpectedly: signal SIGKILL$/);
  });

  test("a client that cannot be run is a failure", async () => {
    const c = client({});
    const { error } = await (async () => {
      const result = await runStandingRelay({
        seat: { identityHome: c.home, client: `${c.path}-missing` },
        notify: async () => {}, signal: new AbortController().signal, log: () => {},
      }).then(() => null, (e: Error) => e);
      return { error: result };
    })();
    expect(error?.message).toMatch(/could not start the standing channel.*ENOENT/);
  });
});

function localTime(at: number): string {
  const time = new Date(at);
  return `${String(time.getHours()).padStart(2, "0")}:${String(time.getMinutes()).padStart(2, "0")}`;
}

async function waitFor(condition: () => boolean, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error("condition not met in time");
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

// Shutdown is bounded and abort-aware: the host stopping the plugin releases a
// pending notification and drops queued lines.
describe("the standing relay at shutdown", () => {
  const bounded = <T>(promise: Promise<T>, ms = 8_000) => Promise.race([
    promise,
    new Promise<never>((_, reject) => setTimeout(() => reject(new Error(`not settled within ${ms} ms`)), ms)),
  ]);

  test("does not wait on a notification that never settles", async () => {
    const c = client({ lines: [line(mail("m1"))], exit: "wait" });
    const abort = new AbortController();
    let notified = false;
    const run = relay(c, { signal: abort.signal, notify: () => { notified = true; return new Promise<void>(() => {}); } });
    await waitFor(() => notified);
    abort.abort();
    const { error } = await bounded(run);
    expect(error).toBeNull();
    expect(c.calls()).toContainEqual(["signalled", "SIGTERM"]);
  });

  test("a notification that settles after the stop leaves the lines queued behind it unpresented", async () => {
    const c = client({ lines: [line(mail("m1")), line(mail("m2"))], exit: "wait" });
    const abort = new AbortController();
    const presented: string[] = [];
    let settle: () => void = () => {};
    const run = relay(c, {
      signal: abort.signal,
      notify: (awakening) => {
        presented.push(awakening.meta.message_id ?? "");
        return new Promise<void>((resolve) => { settle = resolve; });
      },
    });
    await waitFor(() => presented.length === 1);
    abort.abort();
    expect((await bounded(run)).error).toBeNull();
    settle();
    await new Promise((resolve) => setTimeout(resolve, 500));
    expect(presented).toEqual(["m1"]);
  });

  test("an unexpected end is reported while a notification is still pending", async () => {
    const c = client({ lines: [line(mail("m1"))], exit: 0 });
    let notified = false;
    const run = relay(c, { notify: () => { notified = true; return new Promise<void>(() => {}); } });
    const { error } = await bounded(run);
    expect(notified).toBe(true);
    expect(error?.message).toMatch(/ended unexpectedly: exit code 0/);
  });

});

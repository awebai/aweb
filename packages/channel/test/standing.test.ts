import { afterEach, describe, expect, test } from "vitest";
import { eventStreamRefusedAwakening, streamStateLine, type ChannelAwakening } from "@awebai/channel-core";
import { runStandingRelay, selectStandingSeat, standingChannelInstructions } from "../src/standing.js";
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
async function relay(c: StandingClient, options: { notify?: (awakening: ChannelAwakening) => Promise<void>; signal?: AbortSignal } = {}) {
  const presented: ChannelAwakening[] = [];
  const logs: string[] = [];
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
  test("runs the pinned client's channel for the seat home, presents each awakening and acks that exact mail after its notification", async () => {
    const c = client({ lines: [line(mail("m1")), line({ kind: "chat", content: "hi", deliveryIntent: "wake", meta: { type: "chat", session_id: "s1" } }), line(mail("m2"))], exit: "wait" });
    const abort = new AbortController();
    const run = relay(c, { signal: abort.signal });
    await waitFor(() => c.calls().filter((call) => call.includes("ack")).length === 2);
    abort.abort();
    const { presented, error } = await run;
    expect(error).toBeNull();
    expect(presented.map((a) => a.meta.message_id ?? a.meta.session_id)).toEqual(["m1", "s1", "m2"]);
    expect(c.calls()).toEqual([
      ["--identity-home", c.home, "channel", "stdio"],
      ["--identity-home", c.home, "mail", "ack", "--", "m1"],
      ["--identity-home", c.home, "mail", "ack", "--", "m2"],
      ["signalled", "SIGTERM"],
    ]);
  });

  test("a mail is acked only after Claude took its notification; a failed presentation leaves it unacked", async () => {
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
    await waitFor(() => c.calls().some((call) => call.includes("ack")));
    abort.abort();
    const { logs, error } = await run;
    expect(error).toBeNull();
    expect(seen).toEqual(["m1", "m2"]);
    expect(c.calls().filter((call) => call.includes("ack"))).toEqual([["--identity-home", c.home, "mail", "ack", "--", "m2"]]);
    expect(logs.join("\n")).toMatch(/could not present .*m1/);
  });

  test("an undecryptable mail notice is presented and not acked, as the channel loop does", async () => {
    const notice = mail("m1", { content_withheld: "true", encrypted: "true", decrypted: "false", decrypt_error: "decryption_failed" });
    const c = client({ lines: [line(notice)], exit: "wait" });
    const abort = new AbortController();
    const run = relay(c, { signal: abort.signal });
    await waitFor(() => c.calls().length === 1);
    await new Promise((resolve) => setTimeout(resolve, 200));
    abort.abort();
    const { presented } = await run;
    expect(presented).toEqual([notice]);
    expect(c.calls().filter((call) => call.includes("ack"))).toEqual([]);
  });

  test("a stream state is operator status: logged, never presented, never an ack, never a second refusal notice", async () => {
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
    expect(c.calls().filter((call) => call.includes("ack"))).toEqual([]);
  });

  test("an unknown typed line or a malformed line is never presented and never acks", async () => {
    const c = client({ lines: [line({ ...mail("m9"), type: "mail" }), line({ type: "presence" }), "not json", line({ kind: "mail", content: "x", meta: { message_id: 7 }, deliveryIntent: "wake" })], exit: "wait" });
    const abort = new AbortController();
    const run = relay(c, { signal: abort.signal });
    await waitFor(() => c.calls().length === 1);
    await new Promise((resolve) => setTimeout(resolve, 300));
    abort.abort();
    const { presented, logs } = await run;
    expect(presented).toEqual([]);
    expect(c.calls().filter((call) => call.includes("ack"))).toEqual([]);
    expect(logs.filter((message) => message.includes("ignored a line"))).toHaveLength(4);
  });

  test("a failed ack is reported and the relay goes on", async () => {
    const c = client({ lines: [line(mail("m1")), line(mail("m2"))], exit: "wait", ackExit: 3 });
    const abort = new AbortController();
    const run = relay(c, { signal: abort.signal });
    await waitFor(() => c.calls().filter((call) => call.includes("ack")).length === 2);
    abort.abort();
    const { presented, logs, error } = await run;
    expect(error).toBeNull();
    expect(presented).toHaveLength(2);
    expect(logs.filter((message) => /could not acknowledge mail m[12]/.test(message))).toHaveLength(2);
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

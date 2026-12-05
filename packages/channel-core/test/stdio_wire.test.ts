import { describe, expect, test } from "vitest";
import { eventStreamRefusedAwakening, parseStdioLine, streamStateLine, type EventStreamState } from "../src/index.js";

// The lines `aweb channel stdio` writes on stdout: each awakening as it is, and
// each change of the stream's state as a typed line. A reader tells them apart
// by a top-level `type`, which an awakening never has.
describe("the stream-state line", () => {
  test("carries every field of the state under its wire name, with its unit in the name", () => {
    const state: EventStreamState = {
      state: "refused", cause: "403", detail: "grant revoked", retryInMs: 30_000,
      nextAttemptAt: 1_765_000_000_123, startsEpisode: true,
    };
    expect(streamStateLine(state)).toEqual({
      type: "stream_state", state: "refused", cause: "403", detail: "grant revoked",
      retry_in_ms: 30_000, next_attempt_at_ms: 1_765_000_000_123, starts_episode: true,
    });
    expect(streamStateLine({ state: "reconnected", endedRefusal: "403" })).toEqual({ type: "stream_state", state: "reconnected", ended_refusal: "403" });
    expect(streamStateLine({ state: "connected" })).toEqual({ type: "stream_state", state: "connected" });
  });

  test("reads back as the state it was written from", () => {
    for (const state of [
      { state: "connected" },
      { state: "disconnected", cause: "connection refused", retryInMs: 2_000 },
      { state: "refused", cause: "verification_unavailable", detail: "retry", nextAttemptAt: 1_765_000_000_000, startsEpisode: true },
      { state: "refused", cause: "401", nextAttemptAt: 1_765_000_060_000 },
      { state: "reconnected", endedRefusal: "401" },
    ] as EventStreamState[]) {
      expect(parseStdioLine(JSON.stringify(streamStateLine(state)))).toEqual({ kind: "stream_state", state });
    }
  });

  test("a malformed state line is ignored, never taken as another state", () => {
    for (const line of [
      { type: "stream_state" },
      { type: "stream_state", state: "streaming" },
      { type: "stream_state", state: "refused", next_attempt_at_ms: "1765000000000" },
      { type: "stream_state", state: "refused", next_attempt_at_ms: 1.5 },
      { type: "stream_state", state: "disconnected", retry_in_ms: -1 },
      { type: "stream_state", state: "refused", starts_episode: false },
      { type: "stream_state", state: "reconnected", ended_refusal: 401 },
    ]) {
      expect(parseStdioLine(JSON.stringify(line)).kind, JSON.stringify(line)).toBe("ignored");
    }
  });
});

describe("an awakening line", () => {
  const mail = { kind: "mail", content: "hello", meta: { type: "mail", message_id: "m1", from: "alice" }, deliveryIntent: "wake" };

  test("is read as the awakening it is; its meta.type is ordinary metadata", () => {
    expect(parseStdioLine(JSON.stringify(mail))).toEqual({ kind: "awakening", awakening: mail });
    const refused = eventStreamRefusedAwakening({ state: "refused", cause: "403", nextAttemptAt: 1_765_000_000_000, startsEpisode: true });
    expect(parseStdioLine(JSON.stringify(refused))).toEqual({ kind: "awakening", awakening: refused });
  });

  test("a typed line other than a state is ignored, even one carrying an awakening's fields", () => {
    expect(parseStdioLine(JSON.stringify({ ...mail, type: "mail" }))).toMatchObject({ kind: "ignored" });
    expect(parseStdioLine(JSON.stringify({ type: "presence", state: "connected" }))).toMatchObject({ kind: "ignored" });
  });

  test("a line that is not an awakening is ignored", () => {
    for (const line of [
      "not json",
      "[]",
      "null",
      JSON.stringify({ kind: "mail", content: "x", meta: { message_id: 1 }, deliveryIntent: "wake" }),
      JSON.stringify({ kind: "mail", content: 1, meta: {}, deliveryIntent: "wake" }),
      JSON.stringify({ kind: "letter", content: "x", meta: {}, deliveryIntent: "wake" }),
      JSON.stringify({ kind: "mail", content: "x", meta: {}, deliveryIntent: "shout" }),
      JSON.stringify({ kind: "mail", content: "x", deliveryIntent: "wake" }),
    ]) {
      expect(parseStdioLine(line).kind, line).toBe("ignored");
    }
  });
});

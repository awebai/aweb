import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { eventStreamRefusedAwakening, mailEventLine, parseStdioLine, stdioAwakening, streamStateLine, type ChannelAwakening, type EventStreamState } from "../src/index.js";
import { presentMessageAwakening } from "../src/message_presentation.js";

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

  test("a mail's event is a typed line that a reader which did not ask for it ignores", () => {
    const line = mailEventLine({ messageID: "m1", conversationID: "c1", encrypted: false });
    expect(line).toEqual({ type: "mail_event", message_id: "m1", conversation_id: "c1", encrypted: false });
    expect(parseStdioLine(JSON.stringify(line))).toMatchObject({ kind: "ignored" });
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

// A standing seat reads its mail with its own client and home, never aw: the
// one command an awakening teaches (the withheld notice's recovery) names the
// bound client and the seat's home, quoted.
describe("an awakening on the stdio wire", () => {
  const vector = JSON.parse(readFileSync(new URL("../../../test-vectors/message-presentation-v1.json", import.meta.url), "utf8")) as {
    cases: { name: string; kind: "mail" | "chat"; status: string; sender?: string; from_address?: string; message_id?: string; session_id?: string; recovery: string; decrypt_failed?: boolean }[];
  };
  const seat = { client: "/opt/aweb's tools/aweb", identityHome: "/seats/one home" };
  const taught = (words: string) => `'/opt/aweb'\\''s tools/aweb' ${words} --identity-home '/seats/one home'`;
  const presented = (row: (typeof vector.cases)[number]): ChannelAwakening => presentMessageAwakening({
    kind: row.kind,
    content: "private sample body",
    deliveryIntent: "wake",
    meta: {
      from: row.from_address ?? row.sender ?? "",
      subject: "private sample subject",
      trust_status: row.status,
      message_id: row.message_id ?? "",
      session_id: row.session_id ?? "",
      ...(row.decrypt_failed ? { decrypted: "false", decrypt_error: "private fixture diagnostic" } : {}),
    },
  });

  test.each(vector.cases.filter((row) => row.recovery))("withheld, $name: teaches the bound client and home", (row) => {
    const awakening = presented(row);
    const line = stdioAwakening(awakening, seat);
    expect(line.content).toBe(awakening.content.replace(`use ${row.recovery}.`, `use ${taught(row.recovery.replace(/^aw /, ""))}.`));
    expect(line.content).not.toContain(" aw ");
    expect(line.meta).toEqual(awakening.meta);
    expect(line.kind).toBe(awakening.kind);
    expect(line.deliveryIntent).toBe(awakening.deliveryIntent);
  });

  test.each(vector.cases.filter((row) => !row.recovery))("$name: written as presented", (row) => {
    const awakening = presented(row);
    expect(stdioAwakening(awakening, seat)).toBe(awakening);
  });

  test("a refusal awakening is written as presented", () => {
    const awakening = eventStreamRefusedAwakening({ state: "refused", cause: "403", nextAttemptAt: 1_765_000_000_000, startsEpisode: true });
    expect(stdioAwakening(awakening, seat)).toBe(awakening);
  });

  test("refuses a client or home that is not an absolute path without control characters", () => {
    const withheld = presented(vector.cases.find((row) => row.recovery)!);
    expect(() => stdioAwakening(withheld, { ...seat, client: "aweb" })).toThrow(/absolute/);
    expect(() => stdioAwakening(withheld, { ...seat, identityHome: "/seats/one\nhome" })).toThrow(/absolute/);
  });
});

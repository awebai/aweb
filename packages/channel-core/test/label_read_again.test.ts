import { expect, test, vi } from "vitest";
import { dispatchAgentEvent, type ChannelAwakening } from "../src/channel.js";
import { PinStore } from "../src/identity/pinstore.js";
// @ts-expect-error The stream bridge is plain JavaScript.
import { awakeningAgain, heldMessage } from "../../../framework/oats-package/capabilities/aweb-messaging/lib/held-message.mjs";

// The stream bridge reads a message that waited again, and names its sender with its own copy of
// shownSender. The label is the one that the channel gives for the same message.

const senderKey = "did:key:z6MktojHN9D8obak7C9wjpTzCRrdE5zC6cxt5ANUFnQskgbs";
const permanentID = "did:aw:2CiZ88hVpMFhHrXFhRrpsxVwYqMg";
const messageID = "22222222-2222-4222-8222-222222222222";
const sessionID = "33333333-3333-4333-8333-333333333333";
const team = "backend:acme.com";
const self = { alias: "bob", address: "acme.com/bob", did: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", stableID: "did:aw:3RbiWWrBobBobBobBobBobBobBob" };

async function live(kind: "mail" | "chat", message: Record<string, unknown>) {
  const presented: ChannelAwakening[] = [];
  await dispatchAgentEvent({
    client: { get: vi.fn(async () => ({ messages: [structuredClone(message)] })), post: vi.fn(async () => ({})) } as never,
    self, teamID: team,
    pinStore: new PinStore(),
    trust: {
      normalizeResolvedTrust: async () => ({ status: "verified", stored: false }),
      verifyResponsibility: async () => ({ outcome: "unknown", human_id: null, identity_valid: null, kind: null, reason: "legacy_no_chain" }),
    } as never,
    onAwakening: async (awakening: ChannelAwakening) => { presented.push(awakening); },
  } as never, new Set(), (kind === "mail"
    ? { type: "mail_message", message_id: messageID }
    : { type: "chat_message", message_id: messageID, session_id: sessionID }) as never);
  expect(presented).toHaveLength(1);
  return presented[0];
}

const row = (team_id: string, more: Record<string, unknown> = {}) => ({ sender_membership: { team_id, state: "active", member_did_aw: null, member_did_key: senderKey, member_alias: "yara", ...more } });
const senders: Array<[string, Record<string, unknown>, string]> = [
  ["a teammate", row(team), "yara"],
  ["a teammate who has another name now", row(team, { member_alias: "ana" }), "ana"],
  ["a teammate with an address and no permanent ID", { from_address: "acme.com/yara", ...row(team) }, "yara"],
  ["a member of another team", row("ops:other.org"), "ops:other.org/yara"],
  ["a member of another team of the same domain", row("ops:acme.com"), "ops:acme.com/yara"],
  ["a sender who left the team", row(team, { state: "inactive" }), "yara (team not known)"],
  ["a sender with no member row", {}, "yara (team not known)"],
  ["a sender with an address", { from_stable_id: permanentID, from_address: "other.org/yara", ...row("ops:other.org") }, "other.org/yara"],
  ["a member of another team with a permanent ID and no address", { from_stable_id: permanentID, ...row("ops:other.org") }, "yara (team not known)"],
  ["a teammate with a permanent ID and no address", { from_stable_id: permanentID, ...row(team, { member_did_aw: permanentID }) }, "yara"],
];

test.each((["mail", "chat"] as const).flatMap((kind) => senders.map(([name, fields, label]) => [kind, name, fields, label] as const)))("%s: %s has one label, live and when the stream bridge reads the message again", async (kind, _, fields, label) => {
  const message = kind === "mail"
    ? { message_id: messageID, conversation_id: sessionID, from_agent_id: "a", from_alias: "yara", from_did: senderKey, subject: "s", body: "text", priority: "normal", created_at: "2026-12-24T00:00:00Z", ...fields }
    : { message_id: messageID, conversation_id: sessionID, from_agent: "yara", from_did: senderKey, body: "text", timestamp: "2026-12-24T00:00:00Z", sender_leaving: false, ...fields };
  const awakening = await live(kind, message);
  const again = awakeningAgain(heldMessage(awakening), { ...message, verification_status: "verified" }, { client: "aweb", team });
  expect([awakening.meta.from, again.meta.from]).toEqual([label, label]);
});

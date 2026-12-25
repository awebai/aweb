import * as ed from "@noble/ed25519";
import { expect, test, vi } from "vitest";
import { fetchHistory } from "../src/api/chat.js";
import { fetchInbox } from "../src/api/mail.js";
import { dispatchAgentEvent, type ChannelAwakening } from "../src/channel.js";
import { computeDIDKey } from "../src/identity/did.js";
import { PinStore } from "../src/identity/pinstore.js";
import { canonicalJSON, signMessage, type MessageEnvelope } from "../src/identity/signing.js";
import { SenderTrustManager } from "../src/identity/trust.js";

// Every sender field that a message claims is confirmed, or the message is not
// verified: in plain text the permanent ID that the signature covers is compared
// with the row's, as an envelope's is (test-vectors/trust/row-sender-v1.json).
const key = new Uint8Array(32).fill(31);
const did = computeDIDKey(ed.getPublicKey(key));
const own = "did:aw:2CiZ88hVpMFhHrXFhRrpsxVwYqMg";
const session = "33333333-3333-4333-8333-333333333333";

/** The service's answer that holds one message, signed with the claimed ID beside the row's. */
async function stored(kind: "mail" | "chat", signed: string | undefined, row: string | undefined) {
  const envelope: MessageEnvelope = {
    type: kind, from: "acme.com/yara", from_did: did, to: "acme.com/bob", to_did: "", subject: kind === "mail" ? "s" : "", body: "text",
    timestamp: "2026-12-24T00:00:00Z", message_id: "22222222-2222-4222-8222-222222222222", conversation_id: session,
    ...(signed ? { from_stable_id: signed } : {}),
  };
  const fields = {
    message_id: envelope.message_id, conversation_id: session, subject: envelope.subject, body: envelope.body, from_did: did, from_stable_id: row,
    from_address: envelope.from, signed_payload: canonicalJSON(envelope), signature: await signMessage(key, envelope), signing_key_id: did,
  };
  return { messages: [kind === "mail" ? { ...fields, from_alias: "yara", created_at: envelope.timestamp } : { ...fields, from_agent: "yara", timestamp: envelope.timestamp }] };
}

async function read(kind: "mail" | "chat", signed: string | undefined, row: string | undefined) {
  const answer = await stored(kind, signed, row);
  const client = { get: async () => answer } as never;
  const [message] = kind === "mail" ? await fetchInbox(client) : await fetchHistory(client, session);
  return [message.verification_status, message.from_stable_id];
}

test.each(["mail", "chat"] as const)("%s: a signed permanent ID that is not the row's is a mismatch, and the row's is kept", async (kind) => {
  expect(await read(kind, own, own)).toEqual(["verified", own]);
  expect(await read(kind, undefined, own)).toEqual(["verified", own]);
  // What the row leaves out stays a claim, for the sender's checks.
  expect(await read(kind, own, undefined)).toEqual(["verified", own]);
  expect(await read(kind, "did:aw:another", own)).toEqual(["identity_mismatch", own]);
  expect(await read(kind, "123456789", own)).toEqual(["identity_mismatch", own]);
});

// Stale is said of the moment, not of the message: nothing is kept that holds
// it stale once the registry answers.
test.each([["mail", false], ["mail", true], ["chat", false], ["chat", true]] as const)(
  "%s: the same stored message is stale while the registry is away and verified when it answers (an entry of the key alone: %s)", async (kind, entry) => {
    const answer = await stored(kind, own, own);
    let away = true, now = 0;
    const registry = {
      idStatus: { enrollmentFor: async () => ({ state: "not_enrolled", domain: null }) },
      resolveIdentity: async () => {
        if (away) throw new Error("registry unavailable");
        return { did, stableID: own, address: "acme.com/yara", custody: "self", identityScope: "global" };
      },
      verifyStableIdentity: async () => away ? { outcome: "OK_DEGRADED" } : { outcome: "OK_VERIFIED", currentDidKey: did },
    };
    const client = { get: vi.fn(async () => structuredClone(answer)), post: vi.fn(async () => ({})) };
    const trust = new SenderTrustManager(client as never, registry as never, "ops:other.test", "", "", () => now);
    const pinStore = new PinStore();
    if (entry) pinStore.storePin(did, "acme.com/yara", "", "");
    const read = async () => {
      const presented: ChannelAwakening[] = [];
      await dispatchAgentEvent({ client: client as never, trust, pinStore, pinStoreWriter: { compareAndSet: async () => {} } as never,
        self: { alias: "bob", address: "", did: "did:key:bob", stableID: "" }, onAwakening: (awakening) => { presented.push(awakening); } },
      new Set(), { type: kind === "mail" ? "mail_message" : "chat_message", message_id: answer.messages[0].message_id, session_id: session } as never);
      return presented.map(({ meta }) => meta.trust_status);
    };
    expect(await read()).toEqual(["verification_stale"]);
    away = false;
    now = 60_001; // past the longest time that a failed read is kept
    expect(await read()).toEqual(["verified"]);
    expect(pinStore.addresses.get("acme.com/yara")).toBe(own);
  });

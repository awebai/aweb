import * as ed from "@noble/ed25519";
import { expect, test } from "vitest";
import { fetchHistory } from "../src/api/chat.js";
import { fetchInbox } from "../src/api/mail.js";
import { computeDIDKey } from "../src/identity/did.js";
import { canonicalJSON, signMessage, type MessageEnvelope } from "../src/identity/signing.js";

// Every sender field that a message claims is confirmed, or the message is not
// verified: in plain text the permanent ID that the signature covers is compared
// with the row's, as an envelope's is (test-vectors/trust/row-sender-v1.json).
const key = new Uint8Array(32).fill(31);
const did = computeDIDKey(ed.getPublicKey(key));
const own = "did:aw:2CiZ88hVpMFhHrXFhRrpsxVwYqMg";
const session = "33333333-3333-4333-8333-333333333333";

async function read(kind: "mail" | "chat", signed: string | undefined, row: string | undefined) {
  const envelope: MessageEnvelope = {
    type: kind, from: "acme.com/yara", from_did: did, to: "acme.com/bob", to_did: "", subject: kind === "mail" ? "s" : "", body: "text",
    timestamp: "2026-12-24T00:00:00Z", message_id: "22222222-2222-4222-8222-222222222222", conversation_id: session,
    ...(signed ? { from_stable_id: signed } : {}),
  };
  const fields = {
    message_id: envelope.message_id, conversation_id: session, subject: envelope.subject, body: envelope.body, from_did: did, from_stable_id: row,
    from_address: envelope.from, signed_payload: canonicalJSON(envelope), signature: await signMessage(key, envelope), signing_key_id: did,
  };
  const client = { get: async () => ({ messages: [kind === "mail" ? { ...fields, from_alias: "yara", created_at: envelope.timestamp } : { ...fields, from_agent: "yara", timestamp: envelope.timestamp }] }) } as never;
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

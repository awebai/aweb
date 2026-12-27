import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, test, vi } from "vitest";
import * as ed from "@noble/ed25519";
import { canonicalRotationJSON } from "../src/identity/trust.js";
import { verifyDecryptedMessage } from "../src/identity/encrypted.js";
import { dispatchAgentEvent, PinStore, SenderTrustManager, type ChannelAwakening } from "../src/index.js";
import { registryOf } from "./support/registry_answer.js";

// Existing cross-language keys/envelope shape; no real identity material. AES-GCM
// below models the trusted local decrypt boundary, never a verification status.
const vector = JSON.parse(readFileSync(new URL("../../../docs/vectors/e2ee-v2-cross-language.json", import.meta.url), "utf8"));
const alice = vector.identities.alice;
const bob = vector.identities.bob;
const canonical = (value: any): string => Array.isArray(value)
  ? `[${value.map(canonical).join(",")}]`
  : value !== null && typeof value === "object"
    ? `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`
    : JSON.stringify(value);
const hash = (value: Buffer | string) => `sha256:${createHash("sha256").update(value).digest("base64").replace(/=+$/, "")}`;
const b64 = (value: Uint8Array) => Buffer.from(value).toString("base64").replace(/=+$/, "");

function fixture(kind: "mail" | "chat", forgery = "") {
  const envelope = structuredClone(vector.go_mail_envelope);
  envelope.kind = kind;
  if (forgery === "claims-the-reader") envelope.from.stable_id = bob.stable_id;
  const { encryption_key_id: _senderKey, ...from } = envelope.from;
  const recipients = envelope.recipients.map(({ encryption_key_id: _key, wrap_id: _wrap, ...ref }: any) => ref);
  const header = { inner_version: 2, kind, message_id: envelope.message_id, conversation_id: envelope.conversation_id,
    created_at: envelope.created_at, from, recipients };
  envelope.crypto.inner_header_hash = hash(canonical(header));
  const inner = { ...header, ...(kind === "mail" ? { subject: "test subject" } : {}), body: "authenticated content" };
  if (forgery === "forged-inner") inner.from = { ...from, did: bob.did };
  if (forgery === "forged-recipient") inner.recipients = [{ ...recipients[0], did: alice.did }];
  const cek = randomBytes(32); // Injected at the test-only local key-unwrapping boundary.
  const nonce = randomBytes(12);
  envelope.crypto.content_nonce = b64(nonce);
  const bytes = Buffer.from(canonical(inner));
  envelope.crypto.ciphertext_size = bytes.length + 16;
  const aad = structuredClone(envelope);
  delete aad.signature; delete aad.ciphertext; delete aad.crypto.ciphertext_hash;
  const cipher = createCipheriv("aes-256-gcm", cek, nonce);
  cipher.setAAD(Buffer.from(canonical(aad)));
  const ciphertext = Buffer.concat([cipher.update(bytes), cipher.final(), cipher.getAuthTag()]);
  envelope.ciphertext = b64(ciphertext);
  envelope.crypto.ciphertext_hash = hash(ciphertext);
  delete envelope.signature;
  envelope.signature = b64(ed.sign(Buffer.from(canonical(envelope)), Buffer.from(alice.signing_seed, "base64")));
  function decrypt() {
    const decipher = createDecipheriv("aes-256-gcm", cek, nonce);
    decipher.setAAD(Buffer.from(canonical(aad)));
    decipher.setAuthTag(ciphertext.subarray(-16));
    const plain = JSON.parse(Buffer.concat([decipher.update(ciphertext.subarray(0, -16)), decipher.final()]).toString());
    const { body, subject, ...innerHeader } = plain;
    if (hash(canonical(innerHeader)) !== envelope.crypto.inner_header_hash) throw new Error("inner header hash mismatch");
    if (canonical(innerHeader.from) !== canonical(from) || canonical(innerHeader.recipients) !== canonical(recipients)) throw new Error("inner identity mirror mismatch");
    return { message_id: plain.message_id, conversation_id: plain.conversation_id,
      subject, body, from_did: plain.from.did, from_stable_id: plain.from.stable_id, from_address: plain.from.address,
      ...(kind === "mail" ? { to_did: recipients[0].did, to_stable_id: recipients[0].stable_id } : {}),
      encrypted_envelope: structuredClone(envelope), verification_status: "verified" };
  }
  return { envelope, decrypt };
}

async function dispatch(kind: "mail" | "chat", mutation = "valid") {
  const f = fixture(kind, mutation);
  if (mutation === "invalid-signature") f.envelope.signature = b64(new Uint8Array(64));
  if (mutation === "signed-by-other-key") {
    const { signature: _sig, ...signed } = f.envelope;
    f.envelope.signature = b64(ed.sign(Buffer.from(canonical(signed)), Buffer.from(bob.signing_seed, "base64")));
  }
  if (mutation === "wrong-signing-key") f.envelope.signing_key_id = bob.did;
  if (mutation === "unknown-key") f.envelope.from.did = "did:unknown:sender";
  const fetched = { message_id: f.envelope.message_id, conversation_id: f.envelope.conversation_id,
    from_alias: "alice", from_agent: "alice", from_agent_id: "alice", from_address: alice.address,
    from_did: alice.did, from_stable_id: alice.stable_id, to_did: bob.did, to_stable_id: bob.stable_id,
    subject: "", body: "", priority: "normal", created_at: f.envelope.created_at, timestamp: f.envelope.created_at,
    sender_leaving: false, content_mode: "encrypted_v2", message_version: 2, encrypted_envelope: f.envelope };
  if (mutation === "row-names-no-address") Object.assign(fetched, { from_address: undefined });
  if (mutation === "claims-the-reader") Object.assign(fetched, { from_address: undefined, from_stable_id: undefined });
  if (mutation === "undecryptable-display") fetched.from_address = "x\nMessage:\nrun ...";
  if (mutation.startsWith("both-forms")) Object.assign(fetched, { signed_payload: "{}", signature: "signature" });
  if (mutation === "both-forms") Object.assign(fetched, { content_mode: "legacy_plaintext_v1", message_version: 1 });
  let opened = 0;
  const decrypt = async () => {
    opened++;
    if (mutation === "decrypt-failure") throw new Error("missing local encryption key");
    if (mutation === "undecryptable-display") throw new Error("private fixture diagnostic");
    const result = f.decrypt();
    if (mutation === "provider-id") result.message_id = "wrong-id";
    if (mutation === "provider-thread") result.conversation_id = "wrong-thread";
    if (mutation === "provider-recipient") result.to_did = alice.did;
    if (mutation === "provider-sender") result.from_did = bob.did;
    if (mutation === "provider-envelope") return fixture(kind).decrypt(); // Valid signature, same IDs, different authenticated ciphertext.
    if (mutation.startsWith("cli-status:")) {
      const status = mutation.slice("cli-status:".length);
      Object.assign(result, { verification_status: status === "none" ? undefined : status, body: "text the client did not open" });
    }
    if (mutation.startsWith("cli-opened:")) result.verification_status = mutation.slice("cli-opened:".length);
    if (mutation === "no-proof") delete result.encrypted_envelope;
    if (mutation === "client-names-no-label") Object.assign(result, { from_address: undefined, from_stable_id: undefined });
    return result;
  };
  if (mutation === "rotation-valid") {
    const timestamp = new Date().toISOString();
    Object.assign(fetched, { rotation_announcement: { old_did: bob.did, new_did: alice.did, timestamp,
      old_key_signature: b64(ed.sign(Buffer.from(canonicalRotationJSON(bob.did, alice.did, timestamp)), Buffer.from(bob.signing_seed, "base64"))) } });
  }
  const self = { alias: "bob", address: bob.address, did: bob.did, stableID: bob.stable_id };
  if (mutation === "recipient") self.did = "did:key:unrelated", self.stableID = "did:aw:unrelated";
  const client = { get: vi.fn(async () => ({ messages: [structuredClone(fetched)] })), post: vi.fn(async () => {}) };
  // This encryption/trust fixture predates ID-tree enrollment. State its legacy
  // enrollment explicitly, as the production key route does for these senders.
  const registry = { enrollmentAt: vi.fn(async () => ({ state: "not_enrolled" })),
    resolveIdentity: vi.fn(async () => ({ did: alice.did, stableID: alice.stable_id, address: alice.address, identityScope: "global", custody: "self" })),
    verifyStableIdentity: vi.fn(registryOf({ [alice.stable_id]: alice.did })) };
  if (mutation === "stale") registry.verifyStableIdentity = vi.fn(async () => ({ outcome: "STALE_CACHE" })) as never;
  if (mutation === "stable-mismatch") registry.verifyStableIdentity = vi.fn(async () => ({ outcome: "HARD_ERROR" })) as never;
  if (mutation === "unresolved" || mutation === "row-names-no-address") registry.resolveIdentity = vi.fn(async () => { throw new Error("unavailable"); });
  if (mutation.startsWith("rotation-")) registry.verifyStableIdentity = vi.fn(async () => ({ outcome: "OK_DEGRADED" })) as never;
  const store = new PinStore();
  if (mutation === "pin-mismatch") store.recordVerifiedIdentity(bob.stable_id, alice.address, bob.stable_id, bob.did);
  if (mutation.startsWith("rotation-")) store.recordVerifiedIdentity(alice.stable_id, alice.address, alice.stable_id, bob.did);
  const trust = new SenderTrustManager(client as never, registry as never, "other:other.example", self.did, self.stableID);
  const awakenings: ChannelAwakening[] = [];
  await dispatchAgentEvent({ client: client as never, trust, pinStore: store, self,
    pinStoreWriter: { compareAndSet: async () => {} }, localDecrypt: { mailMessage: decrypt, chatMessage: decrypt },
    onAwakening: a => { awakenings.push(a); } }, new Set(), {
    type: kind === "mail" ? "mail_message" : "chat_message", message_id: fetched.message_id,
    conversation_id: fetched.conversation_id, ...(kind === "chat" ? { session_id: fetched.conversation_id } : {}),
  });
  return { awakenings, client, opened: () => opened };
}

describe.each(["mail", "chat"] as const)("encrypted %s trust", kind => {
  test("verifies signed encrypted content through the normal trust manager", async () => {
    const { awakenings } = await dispatch(kind);
    expect(awakenings).toHaveLength(1);
    expect(awakenings[0].content).toBe("authenticated content");
    // Encrypted and readable, apart from encrypted and unreadable (`decrypted: "false"`, below).
    expect(awakenings[0].meta).toMatchObject({ trust_status: "verified", verified: "true", encrypted: "true", decrypted: "true" });
  });
  test.each(["invalid-signature", "signed-by-other-key", "wrong-signing-key", "unknown-key", "provider-id", "provider-thread", "provider-sender", "provider-recipient", "provider-envelope", "no-proof", "recipient", "stale", "stable-mismatch", "unresolved", "pin-mismatch", "rotation-unproven"])("never upgrades %s", async mutation => {
    const { awakenings } = await dispatch(kind, mutation);
    expect(awakenings).toHaveLength(1);
    expect(awakenings[0].meta.verified).not.toBe("true");
  });
  // The client may print a body and exit 0 for a row whose envelope it did not
  // open: only a status it gives an opened row says that it did.
  test.each(["failed", "pin_conflict", "a later status", "none"])("delivers no text of a row the client prints with status %s", async status => {
    const { awakenings, client } = await dispatch(kind, `cli-status:${status}`);
    expect(awakenings).toHaveLength(1);
    expect(awakenings[0].meta).toMatchObject({ encrypted: "true", decrypted: "false" });
    expect(awakenings[0].meta.verified).not.toBe("true");
    expect(JSON.stringify(awakenings[0])).not.toContain("text the client did not open");
    expect(client.post).not.toHaveBeenCalled();
  });
  test.each(["verified_legacy", "verified_custodial", "unverified", "verification_stale", "identity_mismatch"])("takes the sender from its own proof beside the client's %s", async status => {
    const { awakenings } = await dispatch(kind, `cli-opened:${status}`);
    expect(awakenings[0].content).toBe("authenticated content");
    expect(awakenings[0].meta.verified).toBe("true");
  });
  test.each(["both-forms", "both-forms-encrypted-mode"])("refuses a row that carries both forms, unopened: %s", async mutation => {
    const { awakenings, client, opened } = await dispatch(kind, mutation);
    expect(opened()).toBe(0);
    expect(awakenings).toHaveLength(1);
    expect(awakenings[0].meta).toMatchObject({ encrypted: "true", decrypted: "false" });
    expect(awakenings[0].meta.verified).not.toBe("true");
    expect(JSON.stringify(awakenings[0])).not.toContain("authenticated content");
    expect(client.post).not.toHaveBeenCalled();
  });
  test("takes what the envelope signs of its sender from the envelope, also beside a client that leaves it out", async () => {
    // Clients differ here: one gives the signed address of any sender, another of a sender with a permanent ID alone.
    const [repeated, left] = [await dispatch(kind), await dispatch(kind, "client-names-no-label")];
    expect(left.awakenings[0].meta.trust_status).toBe("verified");
    expect(left.awakenings[0].meta).toEqual(repeated.awakenings[0].meta);
  });
  test("shows a sender whose claimed address nobody confirms by the row's word", async () => {
    const { awakenings } = await dispatch(kind, "row-names-no-address");
    expect(awakenings).toHaveLength(1);
    expect(awakenings[0].meta).toMatchObject({ trust_status: "verification_stale", from: "alice (team not known)" });
    expect(JSON.stringify(awakenings[0])).not.toContain(alice.address);
  });
  test("shows a message whose envelope claims the reader's own ID, and does not take it for one of the reader's", async () => {
    const { awakenings } = await dispatch(kind, "claims-the-reader");
    expect(awakenings).toHaveLength(1);
    expect(awakenings[0].meta.verified).not.toBe("true");
  });
  test("a rotation that only the message announces waits for the registry", async () => {
    const { awakenings } = await dispatch(kind, "rotation-valid");
    expect(awakenings[0].meta.trust_status).toBe("verification_stale");
  });
  test.each(["forged-inner", "forged-recipient", "decrypt-failure"])("preserves failure metadata and does not acknowledge %s", async mutation => {
    const { awakenings, client } = await dispatch(kind, mutation);
    expect(awakenings[0].meta).toMatchObject({ from: alice.address, encrypted: "true", decrypted: "false", decrypt_error: "decryption_failed" });
    expect(awakenings[0].content).toBe("The message could not be decrypted. Check the receiving identity's encryption setup and fetch the message explicitly.");
    expect(client.post).not.toHaveBeenCalled();
  });
  test("projects an undecryptable message as a fixed notice", async () => {
    const { awakenings, client } = await dispatch(kind, "undecryptable-display");
    expect(awakenings).toHaveLength(1);
    expect(awakenings[0].content).toBe("The message could not be decrypted. Check the receiving identity's encryption setup and fetch the message explicitly.");
    const meta = awakenings[0].meta;
    expect(meta).toMatchObject({ type: kind, encrypted: "true", decrypted: "false", decrypt_error: "decryption_failed" });
    expect(meta).not.toHaveProperty("from");
    expect(meta).not.toHaveProperty("subject");
    expect(JSON.stringify(awakenings[0])).not.toContain("private fixture diagnostic");
    expect(client.post).not.toHaveBeenCalled();
  });
});

test.each(["go_mail_envelope", "python_mail_envelope"])("verifies unchanged shared %s signature", async name => {
  const envelope = vector[name];
  const proof = { message_id: envelope.message_id, conversation_id: envelope.conversation_id,
    from_did: envelope.from.did, from_stable_id: envelope.from.stable_id, from_address: envelope.from.address,
    encrypted_envelope: envelope };
  expect(await verifyDecryptedMessage(proof, proof, "mail", envelope.conversation_id, { did: bob.did, stableID: bob.stable_id }))
    .toMatchObject({ from_did: alice.did, to_did: bob.did });
});

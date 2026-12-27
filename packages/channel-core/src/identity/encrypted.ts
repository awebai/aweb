import { createHash } from "node:crypto";
import { verifySignedPayload, type VerificationStatus } from "./signing.js";
import { decodeRawStdBase64 } from "./base64.js";
import { canonicalJSONValue } from "./canonical.js";

export interface MessageRow {
  content_mode?: string;
  message_version?: number;
  encrypted_envelope?: unknown;
  signed_payload?: string;
  signature?: string;
}

/** Whether a received message has any mark of the encrypted form. */
export function isEncryptedMessage(msg: MessageRow): boolean {
  return msg.content_mode === "encrypted_v2" || msg.message_version === 2 || msg.encrypted_envelope != null;
}

/**
 * What a received row is (docs/trust-model.md, "One signed form for each row").
 * A row that carries both forms is refused: it is not opened, and its signed
 * payload is not read.
 */
export function messageRowForm(msg: MessageRow): "plaintext" | "encrypted" | "refused" {
  if (!isEncryptedMessage(msg)) return "plaintext";
  return msg.content_mode === "encrypted_v2" && !msg.signed_payload && !msg.signature ? "encrypted" : "refused";
}

export interface DecryptedMessageProof {
  message_id: string;
  conversation_id?: string;
  from_did?: string;
  from_stable_id?: string;
  from_address?: string;
  to_did?: string;
  to_stable_id?: string;
  encrypted_envelope?: unknown;
  /** The client's own status of the row: whether it opened the envelope (wasOpened), and never evidence of a sender. */
  verification_status?: string;
}

// Every status that aweb and the released aw give a row whose envelope they
// opened (awid/signing.go). "failed" is a row they did not open.
const openedStatuses: readonly (string | undefined)[] = [
  "verified", "verified_legacy", "verified_custodial", "unverified", "verification_stale", "identity_mismatch",
] satisfies VerificationStatus[];

/**
 * Whether the local client opened the row. Beside any other status, or none,
 * the text is not known to be the envelope's, and is not delivered.
 */
export function wasOpened<T extends { body: string; verification_status?: string }>(decrypted: T | null): decrypted is T {
  return !!decrypted && typeof decrypted.body === "string" && openedStatuses.includes(decrypted.verification_status);
}

type ObjectValue = Record<string, unknown>;
function object(value: unknown): ObjectValue {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("expected object");
  return value as ObjectValue;
}
function text(value: unknown): string {
  if (value === undefined) return "";
  if (typeof value !== "string") throw new Error("expected string");
  return value;
}

// v2 signs the complete JSON envelope except signature. Object keys are sorted;
// arrays retain their order. Do not project away unknown signed fields.
function canonicalEncryptedJSON(value: unknown): string {
  return canonicalJSONValue(value, "unsupported encrypted envelope value");
}
// Go/Python v2 canonicalization omits these optional empty strings. In
// particular Python transmits empty routing fields that Go omits on readback.
// Normalize only the documented fields; unknown fields remain signature-bound.
function optionalStrings(value: ObjectValue, keys: string[]): void {
  for (const key of keys) {
    if (value[key] === undefined) continue;
    const normalized = text(value[key]).trim();
    if (normalized) value[key] = normalized;
    else delete value[key];
  }
}
function envelopeForSignature(value: unknown): ObjectValue {
  const envelope = structuredClone(object(value));
  optionalStrings(envelope, ["reply_to_message_id"]);
  const identityKeys = ["address", "did", "stable_id", "team_id", "encryption_key_id"];
  optionalStrings(object(envelope.from), identityKeys);
  if (!Array.isArray(envelope.recipients) || !Array.isArray(envelope.key_wraps)) throw new Error("missing recipient proof");
  for (const ref of envelope.recipients) optionalStrings(object(ref), [...identityKeys, "wrap_id"]);
  optionalStrings(object(envelope.routing), ["to", "to_did", "to_stable_id", "delivery_origin", "sender_observed_inbound_mode"]);
  optionalStrings(object(envelope.crypto), ["ciphertext_hash"]);
  for (const wrap of envelope.key_wraps) optionalStrings(object(wrap), ["recipient_stable_id", "recipient_did", "recipient_address", "sender_stable_id"]);
  if (envelope.sender_encryption_key === null) delete envelope.sender_encryption_key;
  if (envelope.sender_encryption_key !== undefined) {
    const key = object(envelope.sender_encryption_key);
    for (const field of ["identity_stable_id", "previous_encryption_key_id"]) if (key[field] === null) delete key[field];
    optionalStrings(key, ["identity_stable_id", "previous_encryption_key_id", "custody"]);
    for (const field of ["operation", "version", "identity_did", "encryption_key_id", "encryption_public_key", "algorithm", "created_at", "not_before", "expires_at", "signature"]) {
      key[field] = text(key[field]).trim();
    }
  }
  return envelope;
}

const hash = (value: Uint8Array | string) => `sha256:${createHash("sha256").update(value).digest("base64").replace(/=+$/, "")}`;

export interface AuthenticatedEncryptedIdentity {
  from_did: string;
  from_stable_id: string;
  signed_from: string;
  signed_from_team_id: string;
  to_did: string;
  to_stable_id: string;
}

/** A sender's ID, key and address, each empty when there is none. */
export interface SenderRef {
  did: string;
  stableID: string;
  address: string;
}

/**
 * The sender of a row that an envelope of the signer came in: the key that
 * signed, and of the stable ID and the address only what the row gives and the
 * envelope signs alike. Undefined when the row names another sender. The rule
 * is the Go client's (E2EEIdentityRef.confirms), so both clients agree.
 */
export function confirms(signer: SenderRef, row: SenderRef): SenderRef | undefined {
  const named = row.did ? row.did === signer.did || row.did === signer.stableID : !!row.stableID && row.stableID === signer.stableID;
  const differs = (given: string, signed: string) => !!given && !!signed && given !== signed;
  if (!named || differs(row.stableID, signer.stableID) || differs(row.address, signer.address)) return undefined;
  return {
    did: signer.did,
    // A row may give the stable ID in the place of its DID.
    stableID: signer.stableID === row.stableID || signer.stableID === row.did ? signer.stableID : "",
    address: signer.address === row.address ? signer.address : "",
  };
}

/**
 * The local aw process authenticates plaintext via AEAD and the inner-header
 * mirror. TS independently verifies the exact envelope returned by that process,
 * binds it to the fetched record, then passes only signed identities to its own
 * trust manager. The sender is still a claim, which confirms compares with the
 * record. A CLI verification_status never upgrades a message here.
 */
export async function verifyDecryptedMessage(
  fetched: DecryptedMessageProof,
  decrypted: DecryptedMessageProof,
  kind: "mail" | "chat",
  conversationID: string | undefined,
  self: { did: string; stableID: string },
): Promise<AuthenticatedEncryptedIdentity | undefined> {
  try {
    const envelope = envelopeForSignature(decrypted.encrypted_envelope);
    if (canonicalEncryptedJSON(envelope) !== canonicalEncryptedJSON(envelopeForSignature(fetched.encrypted_envelope))) return;
    if (envelope.message_version !== 2 || envelope.envelope_type !== "aweb.e2ee.message" || envelope.kind !== kind) return;
    if (!text(envelope.message_id) || envelope.message_id !== fetched.message_id || envelope.message_id !== decrypted.message_id) return;
    if (!text(envelope.conversation_id) || envelope.conversation_id !== conversationID || envelope.conversation_id !== decrypted.conversation_id) return;
    if (fetched.conversation_id && fetched.conversation_id !== envelope.conversation_id) return;
    const from = object(envelope.from);
    const did = text(from.did);
    const stable = text(from.stable_id);
    const address = text(from.address);
    if (!did || envelope.signing_key_id !== did) return;
    const { signature, ...signed } = envelope;
    if (await verifySignedPayload(canonicalEncryptedJSON(signed), text(signature), did, text(envelope.signing_key_id)) !== "verified") return;
    const crypto = object(envelope.crypto);
    if (crypto.suite !== "aweb-e2ee-v2.x25519-hkdf-sha256-aes256gcm-ed25519") return;
    const ciphertext = decodeRawStdBase64(text(envelope.ciphertext));
    if (crypto.ciphertext_size !== ciphertext.length || crypto.ciphertext_hash !== hash(ciphertext)) return;
    if (!Array.isArray(envelope.key_wraps) || crypto.key_wraps_hash !== hash(canonicalEncryptedJSON(envelope.key_wraps))) return;
    if (!Array.isArray(envelope.recipients)) return;
    const recipients = envelope.recipients.map(object);
    const recipient = recipients.find(ref => self.stableID && text(ref.stable_id)
      ? ref.stable_id === self.stableID
      : !!self.did && ref.did === self.did);
    if (!recipient) return;
    const recipientDID = text(recipient.did);
    const recipientStable = text(recipient.stable_id);
    // The local client names the key that signed; chat's released JSON has no
    // inner recipient projection, so its signed recipient set above is
    // authoritative.
    if (decrypted.from_did !== did) return;
    const didMatches = (observed: string | undefined, key: string, stableID: string) => !observed || observed === key || (!!stableID && observed === stableID);
    for (const projection of [fetched, decrypted]) {
      if (!didMatches(projection.to_did, recipientDID, recipientStable)) return;
      if (projection.to_stable_id && projection.to_stable_id !== recipientStable) return;
    }
    return { from_did: did, from_stable_id: stable, signed_from: address, signed_from_team_id: text(from.team_id),
      to_did: recipientDID, to_stable_id: recipientStable };
  } catch {
    // Missing proof (including older provider JSON), malformed data, and unknown
    // key types must never upgrade the plaintext fetch's unverified result.
    return;
  }
}

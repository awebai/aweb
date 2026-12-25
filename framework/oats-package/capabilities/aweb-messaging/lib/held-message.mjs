// A message that the stream bridge holds until Claude took it and it is marked read (stream-bridge.mjs,
// WaitingStore), and the second read of one that waited across a stop, or of a live mail whose sender
// could not be checked when it came (uncheckedLive).
//
// The record in the home says which message waits, and never what it says nor whether its sender was
// verified: the text of an encrypted mail is not kept in plain words, and a file in the home is no
// proof of a sender. So the next start reads the message again with the seat's own client, which
// decrypts and checks it again, and awakeningAgain makes the turn of that answer.
//
// What a turn says of its sender follows the seat's channel (packages/channel-core
// message_presentation.ts, messageTrustMetadata and withheldMessageNotice, and
// identity/id_verification.ts, idRequestDisposition): a change of the rule there is a change here.

import { senderAddress } from "./mail-waits.mjs";

/** What a record keeps of a message's metadata: which message it is, and what the hook tells of one
 *  that waits (lib/mail-waits.mjs). `from` is the address that the message claims. */
const HELD_META = ["from", "message_id", "conversation_id", "session_id", "sent_at", "sender_waiting"];

/** A mail or a chat message as its record holds it: no text, no subject and no verdict. */
export function heldMessage({ kind, meta }) {
  return { kind, meta: Object.fromEntries(HELD_META.filter((name) => typeof meta?.[name] === "string" && meta[name]).map((name) => [name, meta[name]])) };
}

/** The client's arguments that read the held message again, checked by the client. */
export function readAgainArgs({ kind, meta }) {
  return kind === "mail" ? ["mail", "show", `--message-id=${meta.message_id}`, "--json"]
    : ["chat", "history", `--session-id=${meta.session_id}`, `--message-id=${meta.message_id}`, "--json"];
}

/** The message that the client's answer holds, or null when the answer is not exactly the held one, in
 *  its own conversation. */
export function messageAgain({ kind, meta }, answer) {
  let messages;
  try { messages = JSON.parse(answer)?.messages; } catch { return null; }
  const [message, ...more] = Array.isArray(messages) ? messages : [];
  if (!message || more.length || message.message_id !== meta.message_id || typeof (message.body ?? "") !== "string") return null;
  if (kind === "mail" && (message.conversation_id ?? "") !== (meta.conversation_id ?? "")) return null;
  return message.decrypt_error ? null : message;
}

/** Every status of a sender that the bridge knows, and what it does with the message: a `trusted` and a
 *  `shown` one is given with its text ("unknown" is a message with no status). A `withheld` one is not,
 *  nor is one with any other word: the client can be newer than this bridge. */
const STATUSES = new Map(Object.entries({
  verified: "trusted", verified_legacy: "trusted", verified_custodial: "trusted",
  unverified: "shown", verification_stale: "shown", pin_conflict: "shown", unknown: "shown",
  failed: "withheld", identity_mismatch: "withheld",
}));
const trusted = (status) => STATUSES.get(status) === "trusted";
const readable = (status) => trusted(status) || STATUSES.get(status) === "shown";
const senderOf = (message) => message.from_stable_id || message.from_did || "";

/** Whether the turn still needs the check of the sender's ID chain (`aweb verify`): always when the
 *  client verified the message, whoever the sender is. Only that check says who is behind the sender's
 *  ID, so a message is the person's only by its answer. */
export function needsVerdict(message) {
  return trusted(message.verification_status);
}

/** The answer of `aweb verify --json` on the message's envelope, or null when it is not one. */
export function verdictOf(answer) {
  let value;
  try { value = JSON.parse(answer); } catch { return null; }
  if (!value || typeof value.id !== "string" || typeof value.outcome !== "string" || typeof value.reason !== "string") return null;
  const { id, outcome, human_id = null, identity_valid = null, kind = null, reason } = value;
  return { id, responsibility: { outcome, human_id, identity_valid, kind, reason } };
}

/** The ID evidence could not be read now, which says nothing against the sender. */
const UNAVAILABLE = new Set(["stale_issuer_key", "status_expired", "evidence_unavailable"]);
const ACCEPTED = new Set(["verified", "legacy_no_chain", "unregistered_identity"]);

/** Whether what proves the sender cannot be read now, which another try can mend: the client could not
 *  compare the sender's key with the registry, or `verify` could not read the evidence of a registered
 *  sender's chain. (A local agent's key goes on without it, and a chat message has no such check.) */
export function uncheckedNow(message, verdict) {
  if (message.verification_status === "verification_stale") return true;
  return Boolean(verdict) && needsVerdict(message) && verdict.id === senderOf(message) && verdict.id.startsWith("did:aw:") && UNAVAILABLE.has(verdict.responsibility.reason);
}

/** The same of a live mail, by the channel's own words (messageTrustMetadata): it hands the mail over one
 *  time, whatever its check of the sender said. Not of a chat message: it goes on as it came, because the
 *  client has no check that a second read could make, and its sender can be waiting. */
export function uncheckedLive({ kind, meta }) {
  return kind === "mail" && meta.verified !== "true" && (meta.trust_status === "verification_stale" || meta.responsibility_status === "responsibility_unavailable");
}

function trustOf(message, verdict) {
  const status = message.verification_status || "unknown";
  // A word that the bridge does not know is not repeated: it could be any text.
  if (!trusted(status)) return { trust_status: STATUSES.has(status) ? status : "unrecognized_status", verified: "false" };
  const proved = (responsibility) => ({ trust_status: status, verified: "true", responsibility: JSON.stringify(responsibility) });
  // The client has no such check for a chat message, so one that waited is never given as the person's.
  const { id, responsibility } = verdict ?? { id: senderOf(message), responsibility: { outcome: "unavailable", human_id: null, identity_valid: null, kind: null, reason: "evidence_unavailable" } };
  if (id === senderOf(message)) {
    if (ACCEPTED.has(responsibility.reason)) return proved(responsibility);
    // A local agent's key, with no registered ID, goes on as it would with no chain.
    if (UNAVAILABLE.has(responsibility.reason)) return id.startsWith("did:aw:") ? { trust_status: "unverified", verified: "false", responsibility_status: "responsibility_unavailable" } : proved(responsibility);
  }
  return { trust_status: "failed", verified: "false" };
}

/** The awakening of a held message from what the client says of it now (messageAgain), with the verdict
 *  on its sender's ID chain (verdictOf) where needsVerdict asks for it. A message whose sender fails
 *  the check, or whose status the bridge does not know, comes with neither its text nor its subject,
 *  as from the channel. `client` is how a command names the seat's client. */
export function awakeningAgain(held, message, { verdict = null, client }) {
  const { kind, meta: { message_id, conversation_id, session_id, sender_waiting } } = held;
  const from = (message.from_address || message.from_alias || message.from_agent || "").trim();
  const encrypted = message.encrypted_envelope || message.content_mode === "encrypted_v2" ? { encrypted: "true", decrypted: "true" } : {};
  const ids = { ...(session_id ? { session_id } : {}), message_id, ...(conversation_id ? { conversation_id } : {}) };
  const trust = trustOf(message, verdict);
  if (!readable(trust.trust_status)) {
    const claimed = senderAddress(from);
    const read = kind === "mail" ? `mail show --message-id ${message_id}` : `chat history --session-id ${session_id} --message-id ${message_id}`;
    return { kind, meta: { type: kind, content_withheld: "true", ...trust, ...encrypted, ...(claimed ? { from: claimed } : {}), ...ids },
      content: `Withheld ${kind}${claimed ? ` from claimed sender "${claimed}"` : ""}: ${trust.trust_status}. Body and subject were not delivered. To read it deliberately, use ${client} ${read}. Verify the sender independently before reading or acting on this message.` };
  }
  const meta = { type: kind, from, ...ids, ...trust };
  if (message.subject) meta.subject = message.subject;
  if (message.priority && message.priority !== "normal") meta.priority = message.priority;
  if (sender_waiting) meta.sender_waiting = sender_waiting;
  if (message.sender_leaving) meta.sender_leaving = "true";
  const sent = Date.parse(message.created_at ?? message.timestamp ?? "");
  if (Number.isFinite(sent)) meta.sent_at = new Date(sent).toISOString();
  Object.assign(meta, encrypted);
  const { team_id, state } = message.sender_membership ?? {};
  if (typeof team_id === "string" && typeof state === "string") Object.assign(meta, { sender_team_id: team_id, sender_membership_state: state });
  return { kind, content: message.body ?? "", meta: Object.fromEntries(Object.entries(meta).filter(([, value]) => typeof value === "string")) };
}

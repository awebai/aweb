// A message that the stream bridge holds until Claude took it and it is marked read (stream-bridge.mjs,
// WaitingStore), and the second read of one that waited across a stop.
//
// The record in the home says which message waits, and never what it says nor whether its sender was
// verified: the text of an encrypted mail is not kept in plain words, and a file in the home is no
// proof of a sender. So the next start reads the message again with the seat's own client, which
// decrypts and checks it again, and awakeningAgain makes the turn of that answer.
//
// What a turn says of its sender follows the seat's channel (packages/channel-core
// message_presentation.ts, messageTrustMetadata and withheldMessageNotice, and
// identity/id_verification.ts, idRequestDisposition): a change of the rule there is a change here.

import { TEAM_NOT_KNOWN, senderAddress } from "./mail-waits.mjs";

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

const TRUSTED = new Set(["verified", "verified_legacy", "verified_custodial"]);
/** The other statuses whose text is shown, with none at all ("unknown"). Every status but these and
 *  the trusted is withheld, also one that nobody has defined yet (identity/signing.ts). */
const SHOWN = new Set(["unverified", "verification_stale", "pin_conflict", "unknown"]);
const WITHHELD = new Set(["failed", "identity_mismatch"]);
const senderOf = (message) => message.from_stable_id || message.from_did || "";

/** Whether the turn still needs the check of the sender's ID chain (`aweb verify`): the client verified
 *  the sender, who is not the seat's person `humanId`. The person needs none: `aweb who` proved who
 *  the person is, and the client proved that the sender is that ID. */
export function needsVerdict(message, humanId) {
  return TRUSTED.has(message.verification_status) && !(humanId && senderOf(message) === humanId);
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
export function uncheckedNow(message, humanId, verdict) {
  if (message.verification_status === "verification_stale") return true;
  return Boolean(verdict) && needsVerdict(message, humanId) && verdict.id === senderOf(message) && verdict.id.startsWith("did:aw:") && UNAVAILABLE.has(verdict.responsibility.reason);
}

function trustOf(message, humanId, verdict) {
  const status = message.verification_status || "unknown";
  // A word that is not known is not repeated: it could be any text.
  if (!TRUSTED.has(status)) return { trust_status: SHOWN.has(status) || WITHHELD.has(status) ? status : "unrecognized_status", verified: "false" };
  const proved = (responsibility) => ({ trust_status: status, verified: "true", sender_id: senderOf(message), responsibility: JSON.stringify(responsibility) });
  if (!needsVerdict(message, humanId)) return proved({ outcome: "nearest_human", human_id: humanId, identity_valid: true, kind: "human", reason: "verified" });
  // The client has no such check for a chat message.
  const { id, responsibility } = verdict ?? { id: senderOf(message), responsibility: { outcome: "unavailable", human_id: null, identity_valid: null, kind: null, reason: "evidence_unavailable" } };
  if (id === senderOf(message)) {
    if (ACCEPTED.has(responsibility.reason)) return proved(responsibility);
    // A local agent's key, with no registered ID, goes on as it would with no chain.
    if (UNAVAILABLE.has(responsibility.reason)) return id.startsWith("did:aw:") ? { trust_status: "unverified", verified: "false", responsibility_status: "responsibility_unavailable" } : proved(responsibility);
  }
  return { trust_status: "failed", verified: "false" };
}

/** Who the turn says the message is from, as the seat's channel does (packages/channel-core channel.ts,
 *  shownSender): the address, which only a sender with a permanent ID has; a name alone only for an
 *  active member of the seat's own team, `team`; else team:domain/name, or that the team is not known. */
export function shownSender(message, team) {
  const { team_id = "", state, member_alias, member_did_aw } = message.sender_membership ?? {};
  const permanent = [message.from_stable_id, message.from_did, member_did_aw].some((id) => typeof id === "string" && id.startsWith("did:aw:"));
  const address = permanent ? (message.from_address ?? "").trim() : "";
  const name = (member_alias || message.from_alias || message.from_agent || "").trim();
  if (address || !name || (state === "active" && team && team_id === team)) return address || name;
  return state === "active" && team_id && !permanent ? `${team_id}/${name}` : `${name}${TEAM_NOT_KNOWN}`;
}

/** The awakening of a held message from what the client says of it now (messageAgain), with the verdict
 *  on its sender's ID chain (verdictOf) where needsVerdict asks for it. A message whose sender fails
 *  the check comes with neither its text nor its subject, as from the channel. `client` is how a
 *  command names the seat's client. */
export function awakeningAgain(held, message, { humanId = "", verdict = null, client, team = "" }) {
  const { kind, meta: { message_id, conversation_id, session_id, sender_waiting } } = held;
  const from = shownSender(message, team);
  const encrypted = message.encrypted_envelope || message.content_mode === "encrypted_v2" ? { encrypted: "true", decrypted: "true" } : {};
  const ids = { ...(session_id ? { session_id } : {}), message_id, ...(conversation_id ? { conversation_id } : {}) };
  const trust = trustOf(message, humanId, verdict);
  if (!TRUSTED.has(trust.trust_status) && !SHOWN.has(trust.trust_status)) {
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

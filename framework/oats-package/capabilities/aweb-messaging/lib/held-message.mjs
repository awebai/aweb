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
// identity/id_verification.ts, idRequestDisposition): a change of the rule there is a change here. After it
// comes the bridge's own rule: what counts as from inside the seat's team (insideTeam, asCounted).

import { TEAM_NOT_KNOWN, senderAddress } from "./mail-waits.mjs";

/** What a record keeps of a message's metadata: which message it is, and what the hook tells of one
 *  that waits (lib/mail-waits.mjs). `from` is the sender as the channel shows it. */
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
export const evidenceUnavailable = (reason) => UNAVAILABLE.has(reason);
const ACCEPTED = new Set(["verified", "legacy_no_chain", "unregistered_identity"]);

/** Whether what proves a mail's sender cannot be read now, which another try can mend. `meta` says it, in the
 *  channel's own words (messageTrustMetadata), for a live mail and for one that was read again
 *  (awakeningAgain): the client could not compare the sender's key with the registry, or could not read the
 *  evidence of its ID chain. Also of a mail that the client verified, while it cannot be told whether it is from
 *  inside the team (insideTeam). Not of a chat message: it goes on at once, because the client has no check
 *  that a second read could make, and its sender can be waiting. */
export function uncheckedLive({ kind, meta }, seat) {
  if (kind !== "mail") return false;
  if (meta.verified === "true") return insideTeam({ meta }, seat) === "unread";
  return meta.trust_status === "verification_stale" || meta.responsibility_status === "responsibility_unavailable";
}

/** Who answers for the sender, as the client's check of the ID chain said it, or null. */
function responsibilityOf(meta) {
  try { return JSON.parse(meta.responsibility ?? "") ?? null; } catch { return null; }
}

/** Whether a message counts as from inside the seat's team: "yes", "no", or "unread" when nothing says no and
 *  a part of it cannot be read now. It counts so only when all of this holds:
 *  - the client verified the message;
 *  - the service names the seat's own team as the sender's (`sender_team_id`), and the sender as `active` in it;
 *  - the sender's ID chain, which the client itself checked from the signed certificates, is valid and ends at
 *    the seat's own person.
 *  `seat`: `{ team, humanId }`, the seat's own team and person: undefined while it is not known, and "" where the
 *  client says that there is none. */
export function insideTeam({ meta }, { team, humanId }) {
  const chain = responsibilityOf(meta), state = meta.sender_membership_state;
  if (meta.verified !== "true" || !chain) return "no";
  const isOwn = (value, own) => (own === undefined ? "unread" : own && value === own ? "yes" : "no");
  const proved = chain.outcome === "nearest_human" && chain.identity_valid === true && chain.reason === "verified";
  const parts = [
    isOwn(meta.sender_team_id, team),
    state === "active" ? "yes" : state === "unknown" ? "unread" : "no",
    proved ? isOwn(chain.human_id, humanId) : UNAVAILABLE.has(chain.reason) ? "unread" : "no",
  ];
  return parts.includes("no") ? "no" : parts.includes("unread") ? "unread" : "yes";
}

/** The awakenings that a sender wrote. The notice of a room's post names no team of its sender
 *  (`sender_team_id`), so it never counts as from inside. */
const SENT = new Set(["mail", "chat", "room"]);

/** The message as its turn gives it. One from inside the team stays as it came. Every other one is not
 *  verified, and says neither the sender's checked ID nor who answers for the sender; its text stays, as data. */
export function asCounted(awakening, seat) {
  const { kind, meta: { responsibility, sender_id, ...meta } } = awakening;
  if (!SENT.has(kind) || insideTeam(awakening, seat) === "yes") return awakening;
  if (meta.verified === "true" || !meta.trust_status || trusted(meta.trust_status)) meta.trust_status = "unverified";
  if (UNAVAILABLE.has(responsibilityOf({ responsibility })?.reason)) meta.responsibility_status = "responsibility_unavailable";
  return { ...awakening, meta: { ...meta, verified: "false" } };
}

function trustOf(message, verdict) {
  const status = message.verification_status || "unknown";
  // A word that the bridge does not know is not repeated: it could be any text.
  if (!trusted(status)) return { trust_status: STATUSES.has(status) ? status : "unrecognized_status", verified: "false" };
  const proved = (responsibility) => ({ trust_status: status, verified: "true", sender_id: senderOf(message), responsibility: JSON.stringify(responsibility) });
  // The client has no such check for a chat message, so one that waited is never given as the person's.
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
 *  the check, or whose status the bridge does not know, comes with neither its text nor its subject,
 *  as from the channel. `client` is how a command names the seat's client, and `team` the seat's own team. */
export function awakeningAgain(held, message, { verdict = null, client, team = "" }) {
  const { kind, meta: { message_id, conversation_id, session_id, sender_waiting } } = held;
  const from = shownSender(message, team);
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

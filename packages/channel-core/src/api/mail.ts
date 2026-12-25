import type { APIClient } from "./client.js";
import type { MessageEnvelope, VerificationStatus } from "../identity/signing.js";
import type { ReplacementAnnouncement, RotationAnnouncement, SenderMembership } from "../identity/trust.js";
import { messageRowForm } from "../identity/encrypted.js";
import { signsAnotherSenderID, signedMailDisplayMatches, type ReaderIdentity } from "../identity/signed_display.js";
import {
  isTrustedVerificationStatus,
  signedPayloadConversationStatus,
  verifyMessage,
  verifySignedPayload,
} from "../identity/signing.js";

export interface InboxMessage {
  message_id: string;
  conversation_id?: string;
  from_agent_id: string;
  from_alias: string;
  to_alias?: string;
  from_address?: string;
  to_address?: string;
  subject: string;
  body: string;
  priority: string;
  thread_id?: string;
  read_at?: string;
  created_at: string;
  from_did?: string;
  to_did?: string;
  id_chain?: unknown;
  from_stable_id?: string;
  sender_membership?: SenderMembership;
  to_stable_id?: string;
  signature?: string;
  signing_key_id?: string;
  signed_payload?: string;
  content_mode?: string;
  message_version?: number;
  encrypted_envelope?: unknown;
  signed_from?: string;
  signed_from_team_id?: string;
  projected_from_did?: string;
  /** What the row gave of its sender, before an envelope's claim took its place. */
  projected_sender?: { from_stable_id?: string; from_address?: string };
  rotation_announcement?: RotationAnnouncement;
  replacement_announcement?: ReplacementAnnouncement;
  is_contact?: boolean;
  verification_status?: VerificationStatus;
  /** Verification threw, so channel dispatch must leave this record unread. */
  verification_error?: boolean;
}

/** A page of the unread mail, newest first, each message checked as fetchInbox does. */
export async function fetchUnreadPage(
  client: APIClient, limit: number, cursor: string | undefined, log: (message: string) => void, reader: ReaderIdentity, signal?: AbortSignal,
): Promise<{ messages: InboxMessage[]; next?: string }> {
  const params = new URLSearchParams({ unread_only: "true", limit: String(limit) });
  if (cursor) params.set("cursor", cursor);
  const page = await readInbox(client, params, log, reader, signal);
  return { messages: page.messages, next: (page.has_more && page.next_cursor) || undefined };
}

export async function fetchInbox(
  client: APIClient,
  unreadOnly: boolean = true,
  limit: number = 50,
  messageID?: string,
  log: (message: string) => void = (message) => console.error(message),
  reader: ReaderIdentity = { did: "", stableID: "" },
  signal?: AbortSignal,
): Promise<InboxMessage[]> {
  const params = new URLSearchParams();
  if (unreadOnly) params.set("unread_only", "true");
  if (limit > 0) params.set("limit", String(limit));
  if ((messageID || "").trim()) params.set("message_id", messageID!.trim());
  return (await readInbox(client, params, log, reader, signal)).messages;
}

async function readInbox(
  client: APIClient, params: URLSearchParams, log: (message: string) => void, reader: ReaderIdentity, signal?: AbortSignal,
): Promise<{ messages: InboxMessage[]; has_more?: boolean; next_cursor?: string | null }> {
  const path = `/v1/messages/inbox?${params}`;
  const resp = await client.get<{ messages: InboxMessage[]; has_more?: boolean; next_cursor?: string | null }>(path, ...(signal ? [signal] : []));

  // Verify signatures on received messages without letting one malformed
  // record prevent the rest of the inbox from being delivered.
  let verificationErrors = 0;
  for (const msg of resp.messages) {
    try {
      msg.verification_error = false;
      const form = messageRowForm(msg);
      if (form === "refused" || (form === "plaintext" && !displayMatchesSignedClaims(msg, reader))) {
        // The response is left as received: signed metadata is not projected
        // over fields the signature does not cover.
        msg.projected_from_did = msg.from_did;
        msg.verification_status = "failed";
        continue;
      }
      hydrateAddressesFromSignedPayload(msg);
      msg.verification_status = await verifyInboxMessage(msg);
      if (isTrustedVerificationStatus(msg.verification_status) && signsAnotherSenderID(msg.signed_payload, msg.from_stable_id)) {
        msg.verification_status = "identity_mismatch";
      }
    } catch {
      msg.verification_status = "failed";
      msg.verification_error = true;
      verificationErrors++;
      log(`aweb: could not verify inbox message ${JSON.stringify(msg.message_id || "(missing id)")}; it remains unread`);
    }
  }
  if (verificationErrors > 0) {
    const noun = verificationErrors === 1 ? "message" : "messages";
    const verb = verificationErrors === 1 ? "it remains" : "they remain";
    log(`aweb: skipped verification for ${verificationErrors} inbox ${noun}; ${verb} unread`);
  }

  return resp;
}

function displayMatchesSignedClaims(msg: InboxMessage, reader: ReaderIdentity): boolean {
  if (!msg.signed_payload) return true;
  return signedMailDisplayMatches(msg.signed_payload, {
    type: "mail",
    body: msg.body,
    subject: msg.subject,
    message_id: msg.message_id,
    conversation_id: msg.conversation_id,
    from_did: msg.from_did,
    to_did: msg.to_did,
  }, reader);
}

function hydrateAddressesFromSignedPayload(msg: InboxMessage): void {
  msg.projected_from_did = msg.from_did;
  if (!msg.signed_payload) return;
  try {
    const payload = JSON.parse(msg.signed_payload) as {
      from?: string;
      from_did?: string;
      to_did?: string;
      from_stable_id?: string;
      to_stable_id?: string;
      conversation_id?: string;
    };
    if (typeof payload.from_did === "string" && payload.from_did.trim()) {
      msg.from_did = payload.from_did;
    }
    if (typeof payload.from === "string" && payload.from.trim()) {
      msg.signed_from = payload.from;
    }
    if (typeof payload.to_did === "string" && payload.to_did.trim()) {
      msg.to_did = payload.to_did;
    }
    if (!msg.from_stable_id && typeof payload.from_stable_id === "string") {
      msg.from_stable_id = payload.from_stable_id;
    }
    if (!msg.to_stable_id && typeof payload.to_stable_id === "string") {
      msg.to_stable_id = payload.to_stable_id;
    }
    if (!msg.conversation_id && typeof payload.conversation_id === "string") {
      msg.conversation_id = payload.conversation_id;
    }
  } catch {
    // Signature verification will fail if the payload is malformed.
  }
}

export async function ackMessage(
  client: APIClient,
  messageId: string,
): Promise<void> {
  await client.post(`/v1/messages/${encodeURIComponent(messageId)}/ack`);
}

async function verifyInboxMessage(msg: InboxMessage): Promise<VerificationStatus> {
  if (msg.signed_payload && msg.signature && msg.from_did) {
    const status = await verifySignedPayload(
      msg.signed_payload,
      msg.signature,
      msg.from_did,
      msg.signing_key_id || "",
    );
    if (status !== "verified") return status;
    return signedPayloadConversationStatus(msg.signed_payload, msg.conversation_id);
  }

  const from = msg.from_address || msg.from_alias;
  const to = msg.to_address || msg.to_alias || "";

  const env: MessageEnvelope = {
    from,
    from_did: msg.from_did || "",
    to,
    to_did: msg.to_did || "",
    type: "mail",
    subject: msg.subject,
    body: msg.body,
    timestamp: msg.created_at,
    from_stable_id: msg.from_stable_id,
    to_stable_id: msg.to_stable_id,
    message_id: msg.message_id,
    conversation_id: msg.conversation_id,
    signature: msg.signature,
    signing_key_id: msg.signing_key_id,
  };

  const status = await verifyMessage(env);
  if (status === "failed" && msg.conversation_id) {
    const legacyStatus = await verifyMessage({ ...env, conversation_id: undefined });
    return legacyStatus === "verified" ? "verified_legacy" : legacyStatus;
  }
  return status;
}

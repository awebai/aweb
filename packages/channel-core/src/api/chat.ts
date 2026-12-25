import { APIError, type APIClient } from "./client.js";
import type { MessageEnvelope, VerificationStatus } from "../identity/signing.js";
import type { ReplacementAnnouncement, RotationAnnouncement, SenderMembership } from "../identity/trust.js";
import { messageRowForm } from "../identity/encrypted.js";
import { signsAnotherSenderID, signedDisplayMatches } from "../identity/signed_display.js";
import {
  isTrustedVerificationStatus,
  signedPayloadConversationStatus,
  verifyMessage,
  verifySignedPayload,
} from "../identity/signing.js";

export interface ChatMessage {
  message_id: string;
  conversation_id?: string;
  from_agent: string;
  from_address?: string;
  to_address?: string;
  body: string;
  timestamp: string;
  sender_leaving: boolean;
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
}

export async function fetchHistory(
  client: APIClient,
  sessionId: string,
  unreadOnly: boolean = false,
  limit: number = 50,
  messageID?: string,
  signal?: AbortSignal,
): Promise<ChatMessage[]> {
  const params = new URLSearchParams();
  if (unreadOnly) params.set("unread_only", "true");
  if (limit > 0) params.set("limit", String(limit));
  if ((messageID || "").trim()) params.set("message_id", messageID!.trim());

  const path = `/v1/chat/sessions/${encodeURIComponent(sessionId)}/messages?${params}`;
  const resp = await client.get<{ messages: ChatMessage[] }>(path, ...(signal ? [signal] : []));

  for (const msg of resp.messages) {
    // A message read from a conversation is checked against that
    // conversation, not only the one its row names: a row from another
    // conversation is a replay, however it is signed. A server that names no
    // conversation in the row leaves the requested one.
    const rowConversation = msg.conversation_id;
    if (rowConversation && rowConversation !== sessionId) {
      msg.projected_from_did = msg.from_did;
      msg.verification_status = "failed";
      continue;
    }
    msg.conversation_id = sessionId;
    const form = messageRowForm(msg);
    if (form === "refused" || (form === "plaintext" && !displayMatchesSignedClaims(msg))) {
      // The response is left as received: signed metadata is not projected
      // over fields the signature does not cover.
      msg.conversation_id = rowConversation;
      msg.projected_from_did = msg.from_did;
      msg.verification_status = "failed";
      continue;
    }
    hydrateAddressesFromSignedPayload(msg);
    msg.verification_status = await verifyChatMessage(msg);
    // The row's ID, where it gives one, is what the signed claim is compared with.
    if (isTrustedVerificationStatus(msg.verification_status) && signsAnotherSenderID(msg.signed_payload, msg.from_stable_id)) {
      msg.verification_status = "identity_mismatch";
    }
  }

  return resp.messages;
}

function displayMatchesSignedClaims(msg: ChatMessage): boolean {
  if (!msg.signed_payload) return true;
  return signedDisplayMatches(msg.signed_payload, {
    type: "chat",
    body: msg.body,
    message_id: msg.message_id,
    conversation_id: msg.conversation_id,
    from_did: msg.from_did,
    to_did: msg.to_did,
  });
}

function hydrateAddressesFromSignedPayload(msg: ChatMessage): void {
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

const CHAT_MARK_READ_BATCH_SIZE = 1000;

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * The answer a server released before v1.26.28 gives an ids-list read:
 * FastAPI's 422 validation refusal naming the missing up_to_message_id, since
 * its MarkReadRequest required that field and forbade others
 * (server/src/aweb/routes/chat.py, server-v1.8.1 through server-v1.26.24).
 */
function isOlderServerWatermarkAnswer(error: unknown): boolean {
  if (!(error instanceof APIError) || error.statusCode !== 422) return false;
  let refusal: unknown;
  try {
    refusal = JSON.parse(error.body);
  } catch {
    return false;
  }
  const detail = (refusal as { detail?: unknown } | null)?.detail;
  if (!Array.isArray(detail)) return false;
  return detail.some((entry: unknown) => {
    const item = entry as { type?: unknown; loc?: unknown } | null;
    return item?.type === "missing" && Array.isArray(item.loc) && item.loc.length === 2
      && item.loc[0] === "body" && item.loc[1] === "up_to_message_id";
  });
}

function hasWellFormedMessageIDs(messageIds: readonly string[]): boolean {
  return messageIds.every((messageId) => UUID_PATTERN.test(messageId));
}

export async function markRead(
  client: APIClient,
  sessionId: string,
  messageIds: readonly string[],
): Promise<void> {
  if (messageIds.length === 0) {
    throw new Error("aweb: cannot mark chat read without presented message IDs");
  }
  const path = `/v1/chat/sessions/${encodeURIComponent(sessionId)}/read`;
  // Chunks commit independently. On failure, confirmed earlier chunks stay read
  // and this error stops later chunks so they remain unread and retryable.
  for (let start = 0; start < messageIds.length; start += CHAT_MARK_READ_BATCH_SIZE) {
    const chunk = messageIds.slice(start, start + CHAT_MARK_READ_BATCH_SIZE);
    try {
      try {
        await client.post(path, { message_ids: chunk });
      } catch (error) {
        // The exact request is always sent first so the server remains the
        // authoritative validator. Only an older server's answer to the
        // ids-list shape is retried; every other refusal is shown as itself,
        // since a watermark would mark unpresented messages read.
        if (!isOlderServerWatermarkAnswer(error) || !hasWellFormedMessageIDs(chunk)) throw error;
        try {
          // Old servers only support a range watermark. The newest presented ID
          // intentionally preserves their deployed-client semantics, including
          // marking any unpresented gaps before it.
          await client.post(path, { up_to_message_id: chunk[chunk.length - 1] });
        } catch {
          throw error;
        }
      }
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      throw new Error(
        `aweb: marked ${start} of ${messageIds.length} presented chat messages; `
        + `next mark-read chunk failed: ${detail}`,
        { cause: error },
      );
    }
  }
}

async function verifyChatMessage(msg: ChatMessage): Promise<VerificationStatus> {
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

  const from = msg.from_address || msg.from_agent;

  const env: MessageEnvelope = {
    from,
    from_did: msg.from_did || "",
    to: msg.to_address || "",
    to_did: msg.to_did || "",
    type: "chat",
    subject: "",
    body: msg.body,
    timestamp: msg.timestamp,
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

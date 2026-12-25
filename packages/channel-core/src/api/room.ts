import type { APIClient } from "./client.js";
import type { InboxMessage } from "./mail.js";
import { signedClaimsEqual } from "../identity/signed_display.js";
import { verifySignedPayload, type MessageEnvelope } from "../identity/signing.js";

export interface RoomMessage extends Omit<InboxMessage, "from_agent_id" | "priority"> {
  team_id: string;
  room_id: string;
  timestamp: string;
}

/** The post is there, and is not what its sender signed. */
export class RoomPostRefusedError extends Error {}

/** Exact lookup verifies without consuming the recipient's pending notice. */
export async function fetchRoomMessage(client: APIClient, team: string, room: string, id: string): Promise<RoomMessage> {
  const message = await client.get<RoomMessage>(`/v1/room/messages/${encodeURIComponent(id)}`);
  const status = await verifySignedPayload(message.signed_payload || "", message.signature || "", message.from_did || "", message.signing_key_id || "");
  if (status !== "verified") throw new RoomPostRefusedError("room post signature failed");
  const signed = JSON.parse(message.signed_payload!) as MessageEnvelope;
  const displayed = {
    type: "chat", to: `team-room:${team}`, conversation_id: room, message_id: id,
    from_did: message.from_did, from: message.from_alias,
    subject: message.subject, body: message.body, timestamp: message.timestamp,
  };
  if (message.team_id !== team || message.room_id !== room || message.conversation_id !== room || message.message_id !== id
      || signed.to_did || signed.to_stable_id || message.signing_key_id !== message.from_did
      || (signed.from_stable_id || "") !== (message.from_stable_id || "")
      || (message.from_address && message.from_address !== signed.from)
      || !signedClaimsEqual(message.signed_payload!, displayed)) {
    throw new RoomPostRefusedError("room post signed bindings failed");
  }
  message.verification_status = status;
  message.projected_from_did = message.from_did;
  message.signed_from = signed.from;
  message.signed_from_team_id = team;
  return message;
}

export async function ackRoomNotice(client: APIClient, id: string): Promise<void> {
  await client.post(`/v1/room/notices/${encodeURIComponent(id)}/ack`, {});
}

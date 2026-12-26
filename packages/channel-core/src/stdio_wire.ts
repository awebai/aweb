// The lines `aweb channel stdio` writes on stdout, one JSON object each, and
// how a reader (the aweb-channel plugin's standing mode, the Pi extension)
// tells them apart.
//
// - An awakening as the channel loop presents it (ChannelAwakening), with the
//   one command it can teach naming the seat's client (stdioAwakening):
//   `kind`, `content`, `meta`, `deliveryIntent`, and never a top-level `type`.
// - A change of the event stream's state: `{"type":"stream_state", ...}` with
//   the fields of EventStreamState under the wire names below. Times are
//   integers in milliseconds, named for their unit.
//
// - A mail's event, the moment it arrives and before the mail is fetched:
//   `{"type":"mail_event","message_id":...,"conversation_id":...,"encrypted":...}`
//   (mailEventLine). It is written only for a reader that asks for it
//   (AWEB_CHANNEL_MAIL_EVENTS=1), and it says only that the seat has the
//   event: the awakening with the mail follows on its own line, or never.
//
// A reader looks at a top-level `type` first. "stream_state" is operator
// status, never presented to the agent: the refusal that starts an episode
// already arrives as its own channel awakening (eventStreamRefusedAwakening).
// Any other typed line, and any line that is not a well-formed awakening, is
// ignored: it is never presented and never acknowledges mail. parseStdioLine
// ignores "mail_event" too: only a reader that asked for it reads it.
import type { EventStreamState } from "./api/events.js";
import type { ChannelAwakening, ChannelAwakeningKind, ChannelDeliveryIntent, MailEventNotice } from "./channel.js";
import { taughtCommand, withheldMessageNotice } from "./message_presentation.js";
import { quotedAbsolutePath } from "./terminal.js";

export interface StreamStateLine {
  type: "stream_state";
  state: EventStreamState["state"];
  cause?: string;
  detail?: string;
  /** How long until the next attempt, in milliseconds (EventStreamState.retryInMs). */
  retry_in_ms?: number;
  /** When the next attempt is made, in epoch milliseconds (EventStreamState.nextAttemptAt). */
  next_attempt_at_ms?: number;
  ended_refusal?: string;
  starts_episode?: true;
}

export type StdioLine =
  | { kind: "awakening"; awakening: ChannelAwakening }
  | { kind: "stream_state"; state: EventStreamState }
  | { kind: "ignored"; reason: string };

const STATES: ReadonlySet<string> = new Set(["connected", "disconnected", "reconnected", "refused"]);
const KINDS: ReadonlySet<string> = new Set<ChannelAwakeningKind>(["mail", "chat", "room", "control", "app", "channel"]);
const INTENTS: ReadonlySet<string> = new Set<ChannelDeliveryIntent>(["wake", "steer", "ambient"]);

export function streamStateLine(state: EventStreamState): StreamStateLine {
  const line: StreamStateLine = { type: "stream_state", state: state.state };
  if (state.cause !== undefined) line.cause = state.cause;
  if (state.detail !== undefined) line.detail = state.detail;
  if (state.retryInMs !== undefined) line.retry_in_ms = state.retryInMs;
  if (state.nextAttemptAt !== undefined) line.next_attempt_at_ms = state.nextAttemptAt;
  if (state.endedRefusal !== undefined) line.ended_refusal = state.endedRefusal;
  if (state.startsEpisode) line.starts_episode = true;
  return line;
}

export interface MailEventLine {
  type: "mail_event";
  message_id: string;
  conversation_id: string;
  encrypted: boolean;
}

export function mailEventLine(event: MailEventNotice): MailEventLine {
  return { type: "mail_event", message_id: event.messageID, conversation_id: event.conversationID, encrypted: event.encrypted };
}

export function parseStdioLine(line: string): StdioLine {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return { kind: "ignored", reason: "not JSON" };
  }
  if (!isRecord(value)) return { kind: "ignored", reason: "not a JSON object" };
  if (Object.prototype.hasOwnProperty.call(value, "type")) {
    if (value.type !== "stream_state") return { kind: "ignored", reason: `unknown line type ${JSON.stringify(value.type)}` };
    const state = readStreamState(value);
    return state ? { kind: "stream_state", state } : { kind: "ignored", reason: "malformed stream_state line" };
  }
  const awakening = readAwakening(value);
  return awakening ? { kind: "awakening", awakening } : { kind: "ignored", reason: "malformed awakening line" };
}

function readStreamState(line: Record<string, unknown>): EventStreamState | null {
  if (typeof line.state !== "string" || !STATES.has(line.state)) return null;
  const state: EventStreamState = { state: line.state as EventStreamState["state"] };
  for (const [wire, field] of [["cause", "cause"], ["detail", "detail"], ["ended_refusal", "endedRefusal"]] as const) {
    if (line[wire] === undefined) continue;
    if (typeof line[wire] !== "string") return null;
    state[field] = line[wire] as string;
  }
  for (const [wire, field] of [["retry_in_ms", "retryInMs"], ["next_attempt_at_ms", "nextAttemptAt"]] as const) {
    if (line[wire] === undefined) continue;
    if (!Number.isSafeInteger(line[wire]) || (line[wire] as number) < 0) return null;
    state[field] = line[wire] as number;
  }
  if (line.starts_episode !== undefined) {
    if (line.starts_episode !== true) return null;
    state.startsEpisode = true;
  }
  return state;
}

function readAwakening(line: Record<string, unknown>): ChannelAwakening | null {
  if (typeof line.kind !== "string" || !KINDS.has(line.kind)) return null;
  if (typeof line.content !== "string") return null;
  if (typeof line.deliveryIntent !== "string" || !INTENTS.has(line.deliveryIntent)) return null;
  if (!isRecord(line.meta) || !Object.values(line.meta).every((value) => typeof value === "string")) return null;
  return {
    kind: line.kind as ChannelAwakeningKind,
    content: line.content,
    meta: line.meta as Record<string, string>,
    deliveryIntent: line.deliveryIntent as ChannelDeliveryIntent,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// The awakening as `aweb channel stdio` writes it for a standing seat. The one
// command an awakening teaches, the withheld notice's recovery, names the
// seat's bound client and home, quoted, as the readers' reply lines do: aw is
// not the seat's client. Every other awakening is written as presented.
export function stdioAwakening(awakening: ChannelAwakening, seat: { client: string; identityHome: string }): ChannelAwakening {
  const client = quotedAbsolutePath(seat.client);
  const home = quotedAbsolutePath(seat.identityHome);
  if (!client || !home) throw new Error("the bound client and the identity home must be absolute paths without control characters");
  const content = withheldMessageNotice(awakening, taughtCommand(client, home));
  return content === undefined ? awakening : { ...awakening, content };
}

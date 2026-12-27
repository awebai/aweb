import { formatAwakeningForAgent, isTrustedVerificationStatus, type ChannelAwakening } from "./channel.js";
import type { VerificationStatus } from "./identity/signing.js";
import { taughtCommand, validatedNoticeID, withheldMessageNotice, type TaughtCommand } from "./message_presentation.js";

export type TerminalReadinessState = "idle" | "working" | "blocked" | "shell" | "unknown" | "stopped" | "not-launched";

export interface TerminalInspection {
  present?: boolean;
  state?: string;
  rawState?: string;
}

export interface TerminalSession {
  inspect(home: string): Promise<TerminalInspection>;
  input(home: string, text: string): Promise<void>;
}

export interface TerminalAwakeningHandlerOptions {
  home: string;
  session: TerminalSession;
  signal?: AbortSignal;
  maxAmbient?: number;
  isPaused?: () => boolean;
  log?: (message: string) => void;
  // The exact executable every taught command names, shell-quoted. Absent,
  // the notices teach aw.
  awCommand?: string;
  // As consumeAgentEvents' roomReader: "" teaches no room command.
  roomReader?: "";
}

export interface TerminalAwakeningStatus {
  ambientQueued: number;
  ambientDropped: number;
}

// Receiving context is supplied separately by the locally trusted registration
// owner, never read from the awakening's message or metadata.
export type TerminalAwakeningHandler = ((awakening: ChannelAwakening, receivingIdentityHome?: string) => Promise<void>) & {
  status: () => TerminalAwakeningStatus;
};

interface AmbientItem {
  key: string;
  awakening: ChannelAwakening;
  receivingIdentityHome?: string;
  resolve: () => void;
  reject: (error: Error) => void;
}

const DEFAULT_MAX_AMBIENT = 50;

export class TerminalInactiveError extends Error {
  constructor(readonly state: TerminalReadinessState) {
    super(`terminal is inactive (state=${state})`);
  }
}

export class TerminalAbortError extends Error {
  constructor() {
    super("terminal delivery aborted");
  }
}

/**
 * Normalize OATS/backend readiness vocabulary for terminal delivery.
 *
 * `unknown` is a conservative terminal state, not an error: tmux-backed
 * sessions may report no useful state. `shell` is explicitly not a harness and
 * must defer to avoid typing message text into a command shell.
 */
export function normalizeTerminalReadiness(raw: string | undefined, present = true): TerminalReadinessState {
  if (!present) return "not-launched";
  switch ((raw || "").trim().toLowerCase()) {
    case "idle":
    case "done":
      return "idle";
    case "working":
    case "busy":
    case "running":
      return "working";
    case "blocked":
      return "blocked";
    case "shell":
    case "generic shell":
    case "generic-shell":
    case "generic_shell":
      return "shell";
    case "stopped":
      return "stopped";
    case "not-launched":
    case "not_launched":
      return "not-launched";
    default:
      return "unknown";
  }
}

export function terminalInputSafeText(text: string): string {
  return text
    .replace(/\r\n?/g, "\n")
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\u0080-\u009F]/g, "");
}

export function quotedAbsolutePath(path: string): string | undefined {
  // Do not strip a path into a different valid path. Refuse terminal controls
  // (including line separators) before shell quoting the exact absolute path.
  if (!path.startsWith("/") || /[\x00-\x1F\x7F-\u009F\u2028\u2029]/.test(path)) return undefined;
  // One that means the same without quotes is written so: a harness that allows
  // a command by its beginning may not know it in quotes (Codex 0.177). The
  // same rule says which paths get such a command at all (plain in framework/
  // oats-package/capabilities/aweb-messaging/lib/unasked.mjs; a test compares).
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(path)) return path;
  return "'" + path.replace(/'/g, "'\\''") + "'";
}

// The CLI the notices teach: aw, or the exact bound executable, as a shell reads it.
interface TaughtCLI {
  command: string;
  roomRead: boolean;
}

function taughtCLI(options: TerminalAwakeningHandlerOptions): TaughtCLI {
  const roomRead = options.roomReader !== "";
  if (options.awCommand === undefined) return { command: "aw", roomRead };
  const command = quotedAbsolutePath(options.awCommand);
  if (!command) throw new Error("the bound executable must be an absolute path without control characters");
  return { command, roomRead };
}

function messageRecoveryCommand(awakening: ChannelAwakening, command: TaughtCommand, roomRead: boolean): string | undefined {
  if (awakening.kind === "room") return roomRead ? command("room read") : undefined;
  const id = validatedNoticeID(awakening.meta.message_id);
  if (awakening.kind === "mail" && id) return command(`mail show --message-id ${id}`);
  if (awakening.kind === "chat") {
    const sessionID = validatedNoticeID(awakening.meta.session_id);
    if (sessionID && id) return command(`chat history --session-id ${sessionID} --message-id ${id}`);
    if (sessionID) return command(`chat history --session-id ${sessionID}`);
  }
  return undefined;
}

function safeAwakeningNotice(awakening: ChannelAwakening, command: TaughtCommand): string {
  const id = validatedNoticeID(awakening.meta.message_id || awakening.meta.event_id) || "id-unavailable";
  return `aweb: new event ${id} waiting — run ${command("events stream --json")}`;
}

function textForTerminalAwakening(awakening: ChannelAwakening, cli: TaughtCLI, receivingIdentityHome?: string): string {
  const quotedHome = receivingIdentityHome === undefined ? undefined : quotedAbsolutePath(receivingIdentityHome);
  const richText = terminalInputSafeText(formatAwakeningForAgent(awakening, cli.command));
  // Present message content and room notices before their accepted-input
  // receipt, after the readiness guard permits input.
  if (awakening.kind === "mail" || awakening.kind === "chat" || awakening.kind === "room") {
    const recovery = quotedHome ? messageRecoveryCommand(awakening, taughtCommand(cli.command, quotedHome), cli.roomRead) : undefined;
    return recovery ? `${richText}\n\nRecovery: ${recovery}` : richText;
  }
  // The channel's own line: nothing in it comes from a message.
  if (awakening.kind === "channel") return awakening.content;
  if (receivingIdentityHome !== undefined && quotedHome === undefined) return safeAwakeningNotice(awakening, taughtCommand(cli.command));
  const notice = safeAwakeningNotice(awakening, taughtCommand(cli.command, quotedHome));
  return quotedHome ? `${notice}\n\n${richText}` : richText;
}

function abortError(): TerminalAbortError {
  return new TerminalAbortError();
}

function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw abortError();
}

function raceAbort<T>(promise: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) return Promise.reject(abortError());
  return new Promise<T>((resolve, reject) => {
    function onAbort() {
      signal?.removeEventListener("abort", onAbort);
      reject(abortError());
    }
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

function ambientKey(awakening: ChannelAwakening): string {
  return awakening.meta.event_id || awakening.meta.message_id || `${awakening.kind}:${awakening.meta.type || "ambient"}`;
}

function rejectItem(item: AmbientItem, error: Error): void {
  item.reject(error);
}

/**
 * Terminal presentation adapter. Presentation is serialized across delivery
 * lanes. Mail and room notices defer while known working; inspect also guards
 * against a bare shell or blocked harness whose modal could consume the text.
 * Wake/steer awakenings reject on input failure so channel-core
 * can re-dispatch and re-fetch unread state. Ambient awakenings are bounded and
 * piggyback on the next wake/steer input.
 */
export function createTerminalAwakeningHandler(options: TerminalAwakeningHandlerOptions): TerminalAwakeningHandler {
  const maxAmbient = options.maxAmbient ?? DEFAULT_MAX_AMBIENT;
  const cli = taughtCLI(options);
  const ambient = new Map<string, AmbientItem>();
  const heldNotices = new Set<string>();
  let ambientDropped = 0;
  let inputTail: Promise<void> = Promise.resolve();

  function rejectAll(error: Error): void {
    for (const item of ambient.values()) rejectItem(item, error);
    ambient.clear();
  }

  if (options.signal) {
    if (options.signal.aborted) rejectAll(abortError());
    options.signal.addEventListener("abort", () => rejectAll(abortError()), { once: true });
  }

  const handler = (async (awakening: ChannelAwakening, receivingIdentityHome?: string): Promise<void> => {
    throwIfAborted(options.signal);
    let heldReason: string | undefined;
    if (awakening.kind === "mail" || awakening.kind === "chat" || awakening.kind === "room") {
      if (awakening.meta.decrypted === "false") {
        heldReason = "could not decrypt";
      } else if (!isTrustedVerificationStatus(awakening.meta.trust_status as VerificationStatus | undefined)) {
        heldReason = "unverified sender";
      }
    }
    if (awakening.deliveryIntent === "ambient" && !heldReason) {
      return new Promise<void>((resolve, reject) => {
        const key = ambientKey(awakening);
        const previous = ambient.get(key);
        if (previous) {
          ambient.delete(key);
          previous.reject(new Error(`ambient awakening superseded: ${key}`));
        }
        ambient.set(key, { key, awakening, receivingIdentityHome, resolve, reject });
        while (ambient.size > maxAmbient) {
          const oldest = ambient.values().next().value as AmbientItem | undefined;
          if (!oldest) break;
          ambient.delete(oldest.key);
          ambientDropped += 1;
          oldest.reject(new Error("ambient awakening dropped because the terminal queue is full"));
        }
      });
    }

    const delivery = inputTail.then(() => present(awakening, receivingIdentityHome, heldReason));
    // A failed input must not poison subsequent callers. Ambient work bypasses
    // this queue because it settles only when a wake/steer input carries it.
    inputTail = delivery.catch(() => {});
    return delivery;
  }) as TerminalAwakeningHandler;

  async function present(awakening: ChannelAwakening, receivingIdentityHome?: string, heldReason?: string): Promise<void> {
    throwIfAborted(options.signal);
    if (options.isPaused?.()) throw new Error("terminal delivery is paused");
    const heldKey = JSON.stringify([receivingIdentityHome, awakening.kind, awakening.meta.message_id, heldReason]);
    if (heldReason && heldNotices.has(heldKey)) throw new Error(`terminal delivery held: ${heldReason}`);
    const ambientBatch = [...ambient.values()];
    let inspection: TerminalInspection;
    try {
      inspection = await raceAbort(options.session.inspect(options.home), options.signal);
    } catch (error) {
      if (error instanceof TerminalAbortError) throw error;
      const detail = error instanceof Error ? error.message : String(error);
      throw new Error(`terminal safety inspect failed before input: ${detail}`);
    }
    throwIfAborted(options.signal);
    const state = normalizeTerminalReadiness(inspection.state ?? inspection.rawState, inspection.present ?? true);
    if (awakening.kind === "room" && state === "working") {
      throw new Error("terminal delivery deferred while pane is working");
    }
    if (state === "blocked" || state === "shell" || state === "stopped" || state === "not-launched") {
      throw new TerminalInactiveError(state);
    }
    // A busy terminal can accept paste/Enter without the harness consuming it.
    // Reject before input so no delivery mark or ack suppresses an idle re-fetch.
    // Unknown readiness retains its released behavior: some backends never
    // identify an idle prompt, and refusing them would strand existing mail.
    if ((awakening.kind === "mail" || awakening.kind === "channel") && state === "working") {
      throw new Error("terminal mail delivery deferred (state=working)");
    }
    if (options.isPaused?.()) throw new Error("terminal delivery is paused");
    const quotedHome = receivingIdentityHome === undefined ? undefined : quotedAbsolutePath(receivingIdentityHome);
    const command = taughtCommand(cli.command, quotedHome);
    const text = heldReason
      ? (awakening.meta.decrypted !== "false" ? withheldMessageNotice(awakening, command) : undefined)
        ?? `[aweb] 1 message held (${heldReason}). Run: ${command(awakening.kind === "mail" ? "mail inbox" : "chat pending")}`
      : [...ambientBatch, { awakening, receivingIdentityHome }]
      .map((item) => textForTerminalAwakening(item.awakening, cli, item.receivingIdentityHome))
      .join("\n\n---\n\n");
    throwIfAborted(options.signal);
    await options.session.input(options.home, text);
    if (heldReason) {
      heldNotices.add(heldKey);
      if (heldNotices.size > 1000) heldNotices.delete(heldNotices.values().next().value!);
      // A notice presents no message content and must not mark it delivered/read.
      throw new Error(`terminal delivery held: ${heldReason}`);
    }
    for (const item of ambientBatch) {
      if (ambient.get(item.key) === item) ambient.delete(item.key);
      item.resolve();
    }
  }

  handler.status = () => ({ ambientQueued: ambient.size, ambientDropped });
  return handler;
}

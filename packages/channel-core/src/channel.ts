import { readReceivedIdChain, receivedIdSubject } from "./identity/received_id_chain.js";
import { idRequestDisposition } from "./identity/id_verification.js";
import { dirname, join } from "node:path";
import { homedir } from "node:os";
import { statSync } from "node:fs";
import { appendFile, mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { lock } from "proper-lockfile";

import { APIClient, APIError, type MemberStandingSource } from "./api/client.js";
import type { AgentConfig } from "./config.js";
import type { ReceiveStreamReceipt } from "./receive.js";
import { streamAgentEvents, formatEventStreamState, localClockTime, type AgentEvent, type EventStreamOptions, type EventStreamState, type EventStreamObserver } from "./api/events.js";
import { classifyStreamFailure } from "./api/stream_policy.js";
import { ackMessage, fetchInbox, fetchUnreadPage, type InboxMessage } from "./api/mail.js";
import { fetchHistory, markRead, type ChatMessage } from "./api/chat.js";
import { fetchRoomMessage, ackRoomNotice, RoomPostRefusedError } from "./api/room.js";
import { ROUND_MS, SetAside, senderKey, type HeldMessage } from "./set_aside.js";
import { terminalInputSafeText } from "./terminal.js";
import { TEAM_NOT_KNOWN, messageTrustMetadata, presentMessageAwakening } from "./message_presentation.js";
import { PinStore, type PinStoreWriter } from "./identity/pinstore.js";
import { RegistryResolver, type EarlyReceivedKeyRead, type ResolveTxt } from "./identity/registry.js";
import { SenderTrustManager, type SenderMembership, type TrustResult } from "./identity/trust.js";
import { type AuthenticatedEncryptedIdentity, confirms, isEncryptedMessage, messageRowForm, verifyDecryptedMessage, wasOpened } from "./identity/encrypted.js";
import { isTrustedVerificationStatus, withholdsMessageContent, type VerificationStatus } from "./identity/signing.js";
import { EventCursor } from "./event_cursor.js";
export { isTrustedVerificationStatus } from "./identity/signing.js";
import {
  createLocalAWDecryptProvider,
  createLocalAWPinStoreWriter,
  PinStoreCASConflictError,
  type LocalDecryptProvider,
} from "./local_aw.js";

export const DEFAULT_PIN_STORE_PATH = join(homedir(), ".config", "aw", "known_agents.yaml");
export const DEFAULT_DELIVERY_STORE_PATH = join(homedir(), ".config", "aw", "channel-delivered-ids.json");
const DEFAULT_UNDELIVERED_LOG_PATH = join(homedir(), ".config", "aw", "channel-undelivered.jsonl");
const MAX_DISPATCHED_IDS = 2000;
const MAX_DELIVERED_IDS = 5000;
const DELIVERED_IDS_TTL_MS = 24 * 60 * 60 * 1000;
/** A mark of this kind is no delivery: the message was set aside (set_aside.ts). */
const HELD_PREFIX = "held:";
const HELD_TTL_MS = 30 * DELIVERED_IDS_TTL_MS;
const MAIL_FETCH_LIMIT = 200;
const CHAT_FETCH_LIMIT = 2000;
const UNREAD_PAGE = 50;
const PIN_STORE_CAS_MAX_ATTEMPTS = 3;
const APP_EVENT_SUMMARY_SEPARATOR = " — ";
const MAX_APP_EVENT_VALUE_LENGTH = 160;
const MAX_APP_EVENT_PAYLOAD_LENGTH = 500;
/** So many messages of one lane are read before their turn. */
const READ_AHEAD_MAX = 16;
const READ_AHEAD_MAX_AGE_MS = 30_000;
const LANE_RETRY_DELAYS_MS = [100, 250, 500];
// A message's fetch that fails for a reason that may pass (classifyStreamFailure's transient) is
// tried again in its lane after these waits; after the last, the message waits for the stream's
// next unread replay. The wait grows and the tries end, so that an outage makes no loop of
// requests. The lane waits too, so its later messages keep their order. With an event cursor, the
// waits also end when the next stream is about to open: it replays the message, and it opens only
// when the deliveries of the last one are done.
const FETCH_RETRY_DELAYS_MS = [2_000, 5_000, 15_000, 30_000];
// A longer Retry-After of the server is waited for instead, up to this.
const FETCH_RETRY_AFTER_MAX_MS = 60_000;

export interface SelfIdentity {
  alias: string;
  address: string;
  did: string;
  stableID: string;
}

/** "channel" is a notice from the channel itself; every other kind carries an event of the stream. */
export type ChannelAwakeningKind = "mail" | "chat" | "room" | "control" | "app" | "channel";
export type ChannelDeliveryIntent = "wake" | "steer" | "ambient";

export interface ChannelAwakening {
  kind: ChannelAwakeningKind;
  content: string;
  meta: Record<string, string>;
  deliveryIntent: ChannelDeliveryIntent;
}

export interface ChannelTraceEntry {
  ts: string;
  component: "aweb-channel-core";
  stage: string;
  event_type: string;
  lane?: string;
  message_id?: string;
  conversation_id?: string;
  session_id?: string;
}

export interface MailEventNotice {
  messageID: string;
  conversationID: string;
  /** The event says that the mail is end-to-end encrypted. */
  encrypted: boolean;
}

export interface ChannelLoopOptions {
  /**
   * Set a message aside that is not to be shown, instead of giving it to
   * onAwakening: it holds no other, stays unread and is tried again. command is
   * the client that the agent lists it with. For a receiver that shows nothing
   * of such a message, as the wake.
   */
  setAside?: { command: string; everyMs?: number; now?: () => number };
  client: APIClient;
  pinStore: PinStore;
  pinStorePath?: string;
  trust: SenderTrustManager;
  self: SelfIdentity;
  signal: AbortSignal;
  onAwakening: (awakening: ChannelAwakening) => Promise<void> | void;
  /**
   * A mail's event, the moment it arrives and before the mail is fetched. It
   * says only that this seat has the event: the mail is not read, not
   * verified and not presented yet, and it may never be presented. It is told
   * once for an event that names its mail and its conversation, and not for
   * a mail that this loop already presented. It is never the mail: it
   * presents nothing and acknowledges nothing, and what it throws is ignored.
   */
  onMailEvent?: (event: MailEventNotice) => void;
  mailAcknowledgment?: "delivery" | "manual";
  /** "manual": the integration marks each chat message read itself. */
  chatAcknowledgment?: "delivery" | "manual";
  deliveryStore?: DeliveryStore;
  deliveryStorePath?: string;
  /** Enable cursor mode for a presentation whose onAwakening waits for delivery. */
  cursorPresentation?: string;
  /**
   * false: a mail or chat fetch that fails fails its delivery at once, for a
   * caller that replays a failed delivery itself (the wake broker, from its
   * receipts and cursor). Otherwise the lane reads it again first
   * (FETCH_RETRY_DELAYS_MS).
   */
  fetchRetry?: boolean;
  undeliveredLog?: UndeliveredLog;
  undeliveredLogPath?: string;
  localDecrypt?: LocalDecryptProvider;
  teamID?: string;
  workdir?: string;
  awCommand?: string;
  /**
   * The command a room notice tells the agent to run to read the post: aw's
   * "aw room read" unless the integration says otherwise, and none when "",
   * for a CLI that has no room reader.
   */
  roomReader?: string;
  pinStoreWriter?: PinStoreWriter;
  log?: (message: string) => void;
  /**
   * Operator diagnostics: every change of the stream's state. Stream state is
   * not presented to the agent, with one exception the loop makes itself: the
   * refusal that starts a refusal episode is presented once through
   * onAwakening (eventStreamRefusedAwakening). A refused retry, the end of a
   * quarantine and every other state present nothing.
   */
  onStreamState?: (state: EventStreamState) => void;
  streamObserver?: EventStreamObserver;
  /**
   * Reads the channel's credentials again from where they are kept, before
   * each retry of a refused event stream (createChannelCredentialReload).
   * Without it a refused stream is retried with the credentials the client holds.
   */
  reloadCredentials?: EventStreamOptions["reloadCredentials"];
  onTrace?: (entry: ChannelTraceEntry) => void;
}

/** The text of the store, or undefined when there is none yet. */
async function readPins(path: string): Promise<string | undefined> {
  try {
    return await readFile(path, "utf-8");
  } catch (error) {
    // Only a genuinely absent file is a fresh first-run empty store. Any other
    // read failure (permissions, I/O) must fail closed so corruption is never
    // silently converted into unannounced first contact.
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return undefined;
    throw new Error(
      `cannot read trust pin store at ${path} (${(error as NodeJS.ErrnoException)?.code ?? "read error"}); refusing to go on without the trust database`,
    );
  }
}

export async function loadPinStore(path: string = DEFAULT_PIN_STORE_PATH): Promise<PinStore> {
  const content = await readPins(path);
  if (content === undefined) return new PinStore();
  try {
    return PinStore.fromYAML(content);
  } catch (error) {
    throw new Error(
      `trust pin store at ${path} is corrupt: ${(error as Error).message}; refusing to start (the existing file is left unchanged — repair or remove it)`,
    );
  }
}

/**
 * Load the pin store for an adapter session. On any load failure it reports the
 * error and returns undefined — never a fresh empty store — so an adapter fails
 * closed instead of silently starting with a discarded trust database. Adapters
 * MUST treat undefined as "do not start the channel".
 */
export async function loadSessionPinStore(
  onError: (message: string) => void,
  load: () => Promise<PinStore> = loadPinStore,
): Promise<PinStore | undefined> {
  try {
    return await load();
  } catch (error) {
    onError(error instanceof Error ? error.message : String(error));
    return undefined;
  }
}

function isExpired(key: string, at: number, now: number): boolean {
  return now - at > (key.startsWith(HELD_PREFIX) ? HELD_TTL_MS : DELIVERED_IDS_TTL_MS);
}

export class DeliveryStore {
  /** What a save must not take over again from the file. */
  private readonly released = new Set<string>();

  private constructor(
    private readonly path: string,
    private entries: Map<string, number>,
  ) {}

  static async load(path: string = DEFAULT_DELIVERY_STORE_PATH): Promise<DeliveryStore> {
    return new DeliveryStore(path, await DeliveryStore.readEntries(path));
  }

  // Read the on-disk marks, dropping expired ones. Only an absent file is a
  // fresh empty store; unreadable or malformed state must remain visible so a
  // later save cannot silently overwrite every durable delivery mark.
  private static async readEntries(path: string): Promise<Map<string, number>> {
    let content: string;
    try {
      content = await readFile(path, "utf-8");
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT") return new Map();
      return DeliveryStore.quarantine(path, `cannot read it (${code ?? "read error"})`, error);
    }

    let raw: unknown;
    try {
      raw = JSON.parse(content);
    } catch (error) {
      return DeliveryStore.quarantine(path, `its JSON is malformed: ${(error as Error).message}`, error);
    }
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      return DeliveryStore.quarantine(path, "it does not contain a JSON object");
    }

    const entries = new Map<string, number>();
    const now = Date.now();
    for (const [key, value] of Object.entries(raw)) {
      let timestamp: number;
      if (typeof value === "number") timestamp = value;
      else if (typeof value === "string") timestamp = Date.parse(value);
      else timestamp = Number.NaN;
      if (!Number.isFinite(timestamp)) {
        return DeliveryStore.quarantine(path, `mark ${JSON.stringify(key)} has an invalid timestamp`);
      }
      if (!isExpired(key, timestamp, now)) entries.set(key, timestamp);
    }
    return entries;
  }

  private static async quarantine(path: string, reason: string, cause?: unknown): Promise<never> {
    const quarantinePath = `${path}.corrupt-${Date.now()}-${process.pid}-${DeliveryStore.quarantineCounter += 1}`;
    try {
      await rename(path, quarantinePath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        throw new Error(
          `delivery store at ${path} was quarantined concurrently after detection (${reason}); retry the operation`,
          { cause: cause ?? error },
        );
      }
      throw new Error(
        `delivery store at ${path} is corrupt (${reason}) and could not be quarantined (${(error as NodeJS.ErrnoException).code ?? "rename error"}); refusing to overwrite it`,
        { cause: cause ?? error },
      );
    }
    throw new Error(
      `delivery store at ${path} was quarantined at ${quarantinePath} because ${reason}; retry the operation to start a fresh store`,
      { cause },
    );
  }

  has(key: string): boolean {
    this.prune();
    return this.entries.has(key);
  }

  mark(key: string): void {
    this.entries.set(key, Date.now());
    this.prune();
  }

  unmark(key: string): void {
    this.entries.delete(key);
  }

  /** The messages that are set aside, for after a restart. */
  heldKeys(): string[] {
    this.prune();
    return [...this.entries.keys()].filter((key) => key.startsWith(HELD_PREFIX)).map((key) => key.slice(HELD_PREFIX.length));
  }

  hold(key: string): void {
    this.released.delete(HELD_PREFIX + key);
    this.mark(HELD_PREFIX + key);
  }

  release(key: string): void {
    this.unmark(HELD_PREFIX + key);
    this.released.add(HELD_PREFIX + key);
  }

  // Persist marks with an atomic, merge-on-save read-modify-write. A plain
  // overwrite would clobber marks another writer added since we loaded — making
  // delivered messages look undelivered and replay on reconnect (default-aajy).
  // The complete transaction must be cross-process exclusive: readback retries
  // can each observe success before a later rename silently replaces it.
  async save(): Promise<void> {
    await mkdir(dirname(this.path), { recursive: true, mode: 0o700 });
    // Node has no portable flock, so use a maintained atomic-directory lock
    // rather than a bespoke stale-lock protocol. A healthy owner heartbeats at
    // 10s and remains live beyond the 30s stale threshold. Each competing save,
    // including immediately after SIGKILL, gives up with ELOCKED after about 5s;
    // only a later call made after the lock age exceeds 30s can reclaim it. A
    // false reclaim can cause redelivery but cannot cross a trust boundary.
    let compromised: Error | undefined;
    const release = await lock(this.path, {
      realpath: false,
      stale: 30_000,
      update: 10_000,
      retries: {
        retries: 200,
        factor: 1,
        minTimeout: 25,
        maxTimeout: 25,
        randomize: true,
      },
      onCompromised: (error) => { compromised = error; },
    });
    try {
      const merged = await DeliveryStore.readEntries(this.path);
      // As they are now, and with no wait until they are replaced: what was marked
      // since this save began is in it, or else stays for the next.
      for (const [key, value] of this.entries) {
        const existing = merged.get(key);
        if (existing === undefined || value > existing) merged.set(key, value);
      }
      const released = [...this.released];
      for (const key of released) merged.delete(key);
      this.entries = merged;
      this.prune();
      await this.writeAtomic();
      if (compromised) throw compromised;
      for (const key of released) this.released.delete(key);
    } finally {
      if (!compromised) await release();
    }
  }

  private async writeAtomic(): Promise<void> {
    const payload = Object.fromEntries(
      [...this.entries.entries()].map(([key, value]) => [key, new Date(value).toISOString()]),
    );
    const data = `${JSON.stringify(payload, null, 2)}\n`;
    // O_EXCL temp + atomic rename, symlink-safe, mode 0600 — matching the pin
    // store (aajc.2), so a crash mid-write cannot corrupt the store.
    const tmp = `${this.path}.tmp-${process.pid}-${Date.now()}-${DeliveryStore.tmpCounter += 1}`;
    const file = await open(tmp, "wx", 0o600);
    try {
      await file.writeFile(data, "utf-8");
      await file.sync();
    } catch (error) {
      await file.close().catch(() => {});
      await rm(tmp, { force: true }).catch(() => {});
      throw error;
    }
    await file.close();
    await rename(tmp, this.path);
  }

  private static tmpCounter = 0;
  private static quarantineCounter = 0;

  private prune(): void {
    const now = Date.now();
    for (const [key, value] of this.entries) {
      if (isExpired(key, value, now)) this.entries.delete(key);
    }
    // What is held has its own bound (set_aside.ts), and no delivery pushes it out.
    const delivered = [...this.entries].filter(([key]) => !key.startsWith(HELD_PREFIX));
    if (delivered.length <= MAX_DELIVERED_IDS) return;
    for (const [key] of delivered.sort((a, b) => a[1] - b[1]).slice(0, delivered.length - MAX_DELIVERED_IDS)) {
      this.entries.delete(key);
    }
  }
}

/**
 * Append-only record of the messages the channel declined to present.
 *
 * A message that is never presented otherwise leaves no trace at all: the skip
 * happens before the delivery mark and before the trust record, the server holds
 * only read_at — which cannot distinguish a dropped message from a read one —
 * and the channel's own log goes to stderr. So a delivery failure can only be
 * reconstructed from message metadata, if at all (aweb-aawv).
 *
 * Deliberately not a DeliveryStore. These entries carry no TTL and are never
 * rewritten: expiring or overwriting the evidence would recreate the gap this
 * record exists to close.
 */
export class UndeliveredLog {
  constructor(private readonly path: string) {}

  async record(entry: { messageID: string; from: string; reason: string }): Promise<void> {
    const line = JSON.stringify({
      message_id: entry.messageID,
      from: entry.from,
      reason: entry.reason,
      at: new Date().toISOString(),
    });
    await mkdir(dirname(this.path), { recursive: true });
    await appendFile(this.path, `${line}\n`, { encoding: "utf-8", mode: 0o600 });
  }
}

export function resolveRegistryFallbackURL(identityRegistryURL: string = ""): string | undefined {
  const envRegistryURL = (process.env.AWID_REGISTRY_URL || "").trim();
  if (envRegistryURL) {
    if (envRegistryURL.toLowerCase() === "local") {
      throw new Error("AWID_REGISTRY_URL=local is not supported; set AWID_REGISTRY_URL=https://api.awid.ai");
    }
    return envRegistryURL;
  }
  const configuredRegistryURL = identityRegistryURL.trim();
  return configuredRegistryURL || undefined;
}

export interface RegistryIdentityConfig {
  registryURL: string;
  address: string;
  teamID?: string;
  /** The registry_url the home stores for the selected team. */
  teamRegistryURL?: string;
  /** RegistryResolver's defaultRegistryURL: null for the clean client. */
  defaultRegistryURL?: string | null;
}

export function createRegistryResolver(
  config: RegistryIdentityConfig,
  resolveTxt?: ResolveTxt,
): RegistryResolver {
  return new RegistryResolver(fetch, resolveTxt, undefined, {
    fallbackRegistryURL: resolveRegistryFallbackURL(config.registryURL),
    identityAddress: config.address,
    teamID: config.teamID,
    teamRegistryURL: resolveRegistryFallbackURL(config.teamRegistryURL),
    defaultRegistryURL: config.defaultRegistryURL,
  });
}

export interface ChannelClientConfig {
  /** The credential directory the configuration was read from. */
  identityHome?: string;
  baseURL: string;
  did: string;
  stableID: string;
  signingKey: Uint8Array;
  teamID: string;
  teamCertificateHeader: string;
  authMode?: "team" | "grant";
  grantID?: string;
}

export function createChannelClient(config: ChannelClientConfig, standing?: MemberStandingSource): APIClient {
  const client = new APIClient(config.baseURL, {
    did: config.did,
    stableID: config.stableID,
    signingKey: config.signingKey,
    teamID: config.teamID,
    teamCertificateHeader: config.teamCertificateHeader,
    authMode: config.authMode,
    grantID: config.grantID,
  }, standing);
  if (config.authMode !== "grant" && !client.hasTeamCertificateAuth(config.teamID)) {
    throw new Error(`selected active team ${config.teamID} is missing certificate signing authentication`);
  }
  return client;
}

export interface ChannelCredentialReloadOptions {
  client: APIClient;
  /** The configuration the channel started with. */
  config: AgentConfig;
  /** Reads the configuration again from the identity home the channel started with. */
  load: () => Promise<AgentConfig>;
  /** The reader identity the channel loop dispatches with. */
  self: SelfIdentity;
  /** The sender trust check the channel loop dispatches with. */
  trust: SenderTrustManager;
  receipt?: ReceiveStreamReceipt;
}

/**
 * Returns the function a channel loop calls before each retry of a refused
 * event stream. It reads the configuration again with load and gives the
 * client the certificate or grant found there, so one renewed on disk, or the
 * key and certificate a key rotation left there, is used without a restart.
 * It is not a way to another identity: a configuration that names another
 * identity home, server, identity, team or way to authenticate is refused
 * and the channel keeps what it holds.
 *
 * A key rotation changes the identity's did:key. Everything that holds it
 * beside the client is given the one read: the reader identity, the sender
 * trust check and the receive receipt.
 */
export function createChannelCredentialReload(options: ChannelCredentialReloadOptions): (signal: AbortSignal) => Promise<void> {
  return async (signal) => {
    const renewed = await options.load();
    // A stream that stopped while the files were read takes nothing from them.
    signal.throwIfAborted();
    if ((renewed.identityHome || "") !== (options.config.identityHome || "")) {
      throw new Error("the credentials read again come from another identity home");
    }
    options.client.renewCredentialsFrom(createChannelClient(renewed));
    options.self.did = renewed.did;
    options.trust.renewSelfDID(renewed.did);
    options.receipt?.renewDID(renewed.did);
  };
}

/**
 * The notice the agent is given when a refusal episode starts: the status or
 * terminal event name, the time of the next attempt, and what it means for
 * the agent. It is from the channel itself: it names no sender and carries no
 * trust status.
 */
export function eventStreamRefusedAwakening(state: EventStreamState): ChannelAwakening {
  const nextAttemptAt = state.nextAttemptAt ?? Date.now();
  return {
    kind: "channel",
    content: `The aweb server refused this channel's event stream (${state.cause}). `
      + "Mail and chat will not arrive until the stream is accepted again. "
      + `The next attempt is at ${localClockTime(nextAttemptAt)}.`,
    deliveryIntent: "wake",
    meta: {
      type: "channel",
      notice: "event_stream_refused",
      cause: state.cause || "",
      next_attempt_at: new Date(nextAttemptAt).toISOString(),
    },
  };
}

function emitTrace(
  options: Pick<ChannelLoopOptions, "onTrace">,
  stage: string,
  event: AgentEvent,
  lane?: string,
): void {
  if (!options.onTrace) return;
  const entry: ChannelTraceEntry = {
    ts: new Date().toISOString(),
    component: "aweb-channel-core",
    stage,
    event_type: event.type,
  };
  if (lane) entry.lane = lane;
  if (event.message_id) entry.message_id = event.message_id;
  if (event.conversation_id) entry.conversation_id = event.conversation_id;
  if (event.session_id) entry.session_id = event.session_id;
  try {
    options.onTrace(entry);
  } catch {
    // Diagnostics must never change delivery behavior.
  }
}

function eventForMessage(event: AgentEvent, messageID: string, conversationID?: string): AgentEvent {
  return {
    ...event,
    message_id: messageID,
    conversation_id: conversationID || event.conversation_id,
  };
}

export async function startChannelLoop(options: ChannelLoopOptions & { teamID: string }): Promise<void> {
  const dispatched = new Set<string>();
  // Per-agent delivery store: one global file shared by every agent on the host
  // let ~95 concurrent agents clobber each other's marks (default-aajy). Scope
  // it to this agent's workspace (.aw) so each writes its own file.
  const deliveryStorePath = options.deliveryStorePath
    || (options.workdir ? join(options.workdir, ".aw", "channel-delivered-ids.json") : DEFAULT_DELIVERY_STORE_PATH);
  const deliveryStore = options.deliveryStore || await DeliveryStore.load(deliveryStorePath);
  const log = options.log || (() => {});
  const presentation = options.cursorPresentation;
  const cursor = presentation ? new EventCursor(
    deliveryStorePath, () => options.client.eventCursorScope(presentation), log,
  ) : undefined;
  const undeliveredLogPath = options.undeliveredLogPath
    || (options.workdir ? join(options.workdir, ".aw", "channel-undelivered.jsonl") : DEFAULT_UNDELIVERED_LOG_PATH);
  const undeliveredLog = options.undeliveredLog || new UndeliveredLog(undeliveredLogPath);
  const localDecrypt = options.localDecrypt || (
    options.workdir ? createLocalAWDecryptProvider({
      workdir: options.workdir,
      awCommand: options.awCommand,
      teamID: options.teamID,
    }) : undefined
  );
  const reportStreamState = options.onStreamState || ((state: EventStreamState) => {
    if (state.state !== "connected") (options.log || console.error)(formatEventStreamState(state));
  });
  await consumeAgentEvents(
    // Retain the undelivered log: dropping it silently loses failure evidence (aweb-aayl).
    { ...options, deliveryStore, undeliveredLog, localDecrypt },
    dispatched,
    streamAgentEvents(
      options.client,
      options.signal,
      (state) => {
        reportStreamState(state);
        if (state.state !== "refused" || !state.startsEpisode) return;
        // The agent hears nothing while its stream is refused, so it is told
        // once that the episode started. Nothing is presented when it ends:
        // the next event shows that.
        Promise.resolve()
          .then(() => options.onAwakening(eventStreamRefusedAwakening(state)))
          .catch((error) => {
            const detail = error instanceof Error ? error.message : String(error);
            (options.log || console.error)(`aweb: could not present the refused event stream to the agent: ${detail}`);
          });
      },
      (event) => emitTrace(options, "frame_parsed", event, eventDispatchLane(event)),
      options.streamObserver,
      { reloadCredentials: options.reloadCredentials, cursor },
    ),
    log,
    cursor,
  );
}

export async function consumeAgentEvents(
  options: Omit<ChannelLoopOptions, "signal" | "log"> & { signal?: AbortSignal },
  dispatched: Set<string>,
  events: AsyncIterable<AgentEvent>,
  log: (message: string) => void = () => {},
  receipts?: {
    track(delivery: Promise<boolean>, event: AgentEvent): void;
    flush?(): Promise<void>;
    /** Of the stream that gives the event now: when it aborts, no fetch of that event waits any more. */
    readonly streamEnd?: AbortSignal;
  },
): Promise<void> {
  const lanes = new Map<string, Array<Promise<boolean>>>();
  const pending = new Set<Promise<boolean>>();
  const over = new AbortController();
  const asideOptions = options.setAside && setMessagesAside(options, dispatched, log);
  const asideRuns = asideOptions?.aside.run(options.signal ? AbortSignal.any([options.signal, over.signal]) : over.signal, options.setAside?.everyMs ?? ROUND_MS);
  const laneOptions: DispatchOptions = asideOptions?.options ?? options;

  for await (const event of events) {
    const lane = eventDispatchLane(event);
    const streamEnd = receipts?.streamEnd;
    emitTrace(options, "event_enqueued", event, lane);
    announceMailEvent(options, dispatched, event);
    // Messages of a lane are read side by side, so that a sender whose registry
    // does not answer holds nobody else's, and take effect one after another.
    const before = lane ? lanes.get(lane) ?? [] : [];
    const turn = (before.at(-1) ?? Promise.resolve()).then(() => emitTrace(options, "lane_job_started", event, lane));
    const room = before.length < READ_AHEAD_MAX ? Promise.resolve() : before[before.length - READ_AHEAD_MAX];
    const job = room
      .then(async () => {
        const applied = await dispatchAgentEventWithRetry(laneOptions, dispatched, event, log, turn, streamEnd);
        pruneDispatched(dispatched);
        emitTrace(options, "lane_job_completed", event, lane);
        return applied;
      })
      .catch(async (error) => {
        await turn;
        emitTrace(options, "lane_job_failed", event, lane);
        if (error instanceof RetryableAwakeningError && (event.type === "mail_message" || event.type === "chat_message" || event.type === "room_post") && !options.signal?.aborted) {
          emitTrace(options, "delivery_retry_exhausted", event, lane);
        }
        const detail = error instanceof Error ? error.message : String(error);
        log(`aweb: could not process an incoming event: ${detail}; it remains pending`);
        return false;
      });
    receipts?.track(job, event);
    pending.add(job);
    if (lane) lanes.set(lane, [...before, job].slice(-READ_AHEAD_MAX));
    void job.finally(() => {
      pending.delete(job);
      if (lane && lanes.get(lane)?.at(-1) === job) lanes.delete(lane);
    });
  }

  await Promise.all([...pending]);
  over.abort();
  await asideRuns;
  await receipts?.flush?.();
}

function setMessagesAside(options: Omit<ChannelLoopOptions, "signal" | "log"> & { signal?: AbortSignal }, dispatched: Set<string>, log: (message: string) => void) {
  const { deliveryStore } = options;
  if (!deliveryStore) throw new Error("messages can only be set aside with a delivery store");
  const busy = new Set<string>();
  const aside: SetAside = new SetAside({
    record: deliveryStore,
    command: options.setAside!.command,
    roomCommand: options.roomReader === "" ? undefined : `${options.setAside!.command} room read`,
    now: options.setAside!.now,
    log,
    async attempt({ kind, conversationID, messageID, sender }) {
      const again = { busy: false, sender };
      const event: AgentEvent = kind === "mail"
        ? { type: "mail_message", message_id: messageID, ...(conversationID ? { conversation_id: conversationID } : {}) }
        : kind === "room" ? { type: "room_post", message_id: messageID, room_id: conversationID, team_id: options.teamID }
        : { type: "chat_message", ...(messageID ? { message_id: messageID } : {}), session_id: conversationID, conversation_id: conversationID };
      await applyAgentEvent({ ...options, aside: { hold: (message) => aside.add(message), busy, again } }, dispatched, event, log, Promise.resolve(), false);
      return !again.busy;
    },
    async unread(cursor) {
      const page = await fetchUnreadPage(options.client, UNREAD_PAGE, cursor, log, options.self, options.signal);
      return { next: page.next, messages: page.messages
        .filter((msg) => !dispatched.has(dispatchKey("mail", msg.conversation_id, msg.message_id)) && !deliveryStore.has(dispatchKey("mail", msg.conversation_id, msg.message_id)))
        .map((msg) => ({ kind: "mail", conversationID: msg.conversation_id || "", messageID: msg.message_id, sender: senderKey(msg), refused: false })) };
    },
    tell: (line) => deliverAwakening(options, { kind: "channel", content: line, meta: { type: "held" }, deliveryIntent: "wake" }),
  });
  return { aside, options: { ...options, aside: { hold: (message: HeldMessage) => aside.add(message), busy } } };
}

// The mail's event is told before its lane runs, so a mail that waits behind
// another one is still known to have arrived.
function announceMailEvent(
  options: Pick<ChannelLoopOptions, "onMailEvent" | "deliveryStore" | "self">,
  dispatched: Set<string>,
  event: AgentEvent,
): void {
  if (!options.onMailEvent || event.type !== "mail_message") return;
  const messageID = typeof event.message_id === "string" ? event.message_id.trim() : "";
  const conversationID = typeof event.conversation_id === "string" ? event.conversation_id.trim() : "";
  if (!messageID || !conversationID) return;
  const key = dispatchKey("mail", conversationID, messageID);
  if (dispatched.has(key) || options.deliveryStore?.has(key)) return;
  const alias = typeof event.from_alias === "string" ? event.from_alias.trim() : "";
  if (alias && alias === options.self.alias.trim()) return;
  try {
    options.onMailEvent({ messageID, conversationID, encrypted: event.encrypted === true });
  } catch {
    // The notice is worth nothing later, and it must never stop the mail.
  }
}

// What the mail's event says of its sender starts that sender's registry
// reads. A mail that was delivered before, or the seat's own mail, starts none.
function startEarlySenderReads(
  options: Pick<ChannelLoopOptions, "trust" | "deliveryStore" | "self">,
  dispatched: Set<string>,
  event: AgentEvent,
): EarlyReceivedKeyRead | undefined {
  const start = options.trust.startEarlySenderReads;
  if (typeof start !== "function") return undefined;
  const messageID = typeof event.message_id === "string" ? event.message_id.trim() : "";
  const stableID = typeof event.from_stable_id === "string" ? event.from_stable_id.trim() : "";
  if (!messageID || !stableID || stableID === options.self.stableID.trim()) return undefined;
  const conversationID = typeof event.conversation_id === "string" ? event.conversation_id.trim() : "";
  const key = dispatchKey("mail", conversationID, messageID);
  if (dispatched.has(key) || options.deliveryStore?.has(key)) return undefined;
  try {
    return start.call(options.trust, stableID, typeof event.from_address === "string" ? event.from_address : "");
  } catch {
    // The reads are only begun sooner here: the mail's checks make their own.
    return undefined;
  }
}

function eventDeliveryIntent(event: AgentEvent): ChannelDeliveryIntent {
  switch (event.type) {
    case "mail_message":
    case "room_post":
      return "wake";
    case "chat_message":
      return event.sender_waiting ? "steer" : "wake";
    case "control_interrupt":
    case "control_pause":
    case "control_resume":
      return "steer";
    case "app_event":
      return event.delivery_intent || "ambient";
    default:
      return "ambient";
  }
}

function shouldRetryEvent(event: AgentEvent): boolean {
  return eventDeliveryIntent(event) !== "ambient";
}

function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw new Error("channel delivery aborted");
}

function abortableDelay(ms: number, signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error("channel delivery aborted"));
      return;
    }
    const timer = setTimeout(done, ms);
    function done() {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }
    function onAbort() {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      reject(new Error("channel delivery aborted"));
    }
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function eventDispatchLane(event: AgentEvent): string {
  switch (event.type) {
    case "mail_message":
      return "mail";
    case "room_post":
      return "room";
    case "chat_message":
      return `chat:${event.session_id || event.conversation_id || "unknown"}`;
    case "app_event":
      return event.event_id ? `app:${event.event_id}` : "";
    default:
      return "";
  }
}

/** The fetch of a handed-over message failed: nothing of it was presented yet. */
class FetchFailedError extends Error {
  constructor(cause: unknown) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    super(detail, { cause });
    this.name = "FetchFailedError";
  }
}

async function fetchForDelivery<T>(fetch: () => Promise<T>): Promise<T> {
  try {
    return await fetch();
  } catch (error) {
    throw new FetchFailedError(error);
  }
}

/** How long to wait before the fetch's next try, or undefined when it is not tried again. */
function fetchRetryWait(error: FetchFailedError, attempt: number): number | undefined {
  if (attempt >= FETCH_RETRY_DELAYS_MS.length) return undefined;
  const cause = error.cause;
  if (classifyStreamFailure(cause).kind !== "transient") return undefined;
  const after = Math.min((cause instanceof APIError ? cause.retryAfterSeconds ?? 0 : 0) * 1000, FETCH_RETRY_AFTER_MAX_MS);
  return Math.max(FETCH_RETRY_DELAYS_MS[attempt], after);
}

class RetryableAwakeningError extends Error {
  constructor(cause: unknown) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    super(detail, { cause });
    this.name = "RetryableAwakeningError";
  }
}

async function deliverAwakening(
  options: Pick<ChannelLoopOptions, "onAwakening">,
  awakening: ChannelAwakening,
): Promise<void> {
  // Every reader gets its facts here, also one that is given them apart from the text.
  const meta = Object.fromEntries(Object.entries(awakening.meta).map(([key, value]) => [key, sanitizeSummaryComponent(value)]));
  try {
    await options.onAwakening({ ...awakening, meta });
  } catch (error) {
    throw new RetryableAwakeningError(error);
  }
}

async function dispatchAgentEventWithRetry(
  options: DispatchOptions,
  dispatched: Set<string>,
  event: AgentEvent,
  log: (message: string) => void,
  turn: Promise<unknown>,
  streamEnd?: AbortSignal,
): Promise<boolean> {
  let attempt = 0;
  let fetchAttempt = 0;
  while (true) {
    throwIfAborted(options.signal);
    try {
      return await applyAgentEvent(options, dispatched, event, log, turn, attempt + fetchAttempt === 0);
    } catch (error) {
      throwIfAborted(options.signal);
      const wait = error instanceof FetchFailedError && options.fetchRetry !== false && !streamEnd?.aborted && shouldRetryEvent(event) ? fetchRetryWait(error, fetchAttempt) : undefined;
      if (wait !== undefined) {
        fetchAttempt += 1;
        const id = typeof event.message_id === "string" && event.message_id ? ` ${event.message_id}` : "";
        log(`aweb: could not fetch ${event.type}${id} (${(error as Error).message}); fetching it again in ${Math.round(wait / 1000)} s (try ${fetchAttempt + 1} of ${FETCH_RETRY_DELAYS_MS.length + 1})`);
        const ends = [options.signal, streamEnd].filter((signal) => signal !== undefined);
        try {
          await abortableDelay(wait, AbortSignal.any(ends));
        } catch (ended) {
          throw options.signal?.aborted ? ended : error;
        }
        continue;
      }
      if (!(error instanceof RetryableAwakeningError) || !shouldRetryEvent(event) || attempt >= LANE_RETRY_DELAYS_MS.length) throw error;
      const detail = error.message;
      log(`aweb: delivery failed for ${event.type}; retrying after re-fetch (${detail})`);
      await abortableDelay(LANE_RETRY_DELAYS_MS[attempt], options.signal);
      attempt += 1;
    }
  }
}

export async function dispatchAgentEvent(
  options: Omit<ChannelLoopOptions, "signal" | "log"> & { signal?: AbortSignal },
  dispatched: Set<string>,
  event: AgentEvent,
  log: (message: string) => void = (message) => console.error(message),
): Promise<void> {
  await applyAgentEvent(options, dispatched, event, log, Promise.resolve());
}

function roomKey({ teamID, self }: Pick<ChannelLoopOptions, "teamID" | "self">, messageID: string): string {
  return `room:${teamID}:${self.stableID || self.did}:${messageID}`;
}

/** With what this loop keeps of the messages that it sets aside. */
type DispatchOptions = Omit<ChannelLoopOptions, "signal" | "log"> & {
  signal?: AbortSignal;
  aside?: {
    hold(message: HeldMessage): Promise<void>;
    /** Messages that are being dealt with, by the queue or beside it. */
    busy: Set<string>;
    /** This is a message that was set aside: one that was read meanwhile is done, and one that is busy, or was not found, is not. */
    again?: { busy: boolean; sender: string };
  };
};

/** From here on an event takes effect: the ones before it in its lane are done. */
async function itsTurn(options: { signal?: AbortSignal }, turn: Promise<unknown>): Promise<void> {
  await turn;
  throwIfAborted(options.signal);
}

/** What read gives, in the event's turn. What was read long before the turn came is read again. */
async function readAhead<T>(options: { signal?: AbortSignal }, turn: Promise<unknown>, read: () => Promise<T>): Promise<T> {
  const ahead = await read();
  const readAt = Date.now();
  await itsTurn(options, turn);
  return Date.now() - readAt > READ_AHEAD_MAX_AGE_MS ? read() : ahead;
}

/** A fetched message. Its key, and whether it is the reader's own, go by the row: opening it puts in the sender that it claims. */
interface Fetched<M, O> { msg: M; key: string; self: boolean; opened(): Promise<O> }

/** The messages, each opened and its sender asked about, side by side, but for those that need neither. */
async function openMessages<M, O extends { check?: { asked: Promise<unknown> } }>(rows: Array<{ msg: M; key: string; self: boolean; skip: boolean }>, open: (msg: M) => Promise<O>): Promise<Array<Fetched<M, O>>> {
  return Promise.all(rows.map(async ({ msg, key, self, skip }) => {
    if (self || skip) return { msg, key, self, opened: () => open(msg) };
    const opening = open(msg);
    // A failure is that message's own, when its turn comes.
    await opening.then(({ check }) => check?.asked).catch(() => {});
    return { msg, key, self, opened: () => opening };
  }));
}

async function applyAgentEvent(
  options: DispatchOptions,
  dispatched: Set<string>,
  event: AgentEvent,
  log: (message: string) => void,
  turn: Promise<unknown>,
  firstTry = true,
): Promise<boolean> {
  const claimed = new Set<string>();
  try {
    return await applyEvent(options, dispatched, event, log, turn, claimed, firstTry);
  } finally {
    for (const key of claimed) options.aside?.busy.delete(key);
  }
}

/** Whether this event deals with the message, and no other does at the time. */
function claim(aside: DispatchOptions["aside"], claimed: Set<string>, key: string): boolean {
  if (!aside || claimed.has(key)) return true;
  if (aside.busy.has(key)) {
    if (aside.again) aside.again.busy = true;
    return false;
  }
  aside.busy.add(key);
  claimed.add(key);
  return true;
}

async function applyEvent(
  options: DispatchOptions,
  dispatched: Set<string>,
  event: AgentEvent,
  log: (message: string) => void,
  turn: Promise<unknown>,
  claimed: Set<string>,
  firstTry: boolean,
): Promise<boolean> {
  if (!["mail_message", "chat_message", "room_post"].includes(event.type)) await itsTurn(options, turn);
  switch (event.type) {
    case "mail_message":
      return dispatchMailEvent(options, dispatched, event, log, turn, claimed, firstTry);
    case "chat_message":
      return dispatchChatEvent(options, dispatched, event, turn, claimed);
    case "room_post":
      await dispatchRoomPostEvent(options, dispatched, event, turn, claimed);
      break;
    case "control_pause":
    case "control_resume":
    case "control_interrupt":
      await deliverAwakening(options, {
        kind: "control",
        content: "",
        deliveryIntent: "steer",
        meta: {
          type: "control",
          signal: event.type.replace("control_", ""),
          signal_id: event.signal_id || "",
        },
      });
      break;
    case "app_event":
      return dispatchAppEvent(options, dispatched, event);
    default:
      break;
  }
  return true;
}

async function dispatchAppEvent(
  options: Omit<ChannelLoopOptions, "signal" | "log"> & { signal?: AbortSignal },
  dispatched: Set<string>,
  event: AgentEvent,
): Promise<boolean> {
  if (!event.event_id) return false;
  const key = dispatchKey("app", event.app_event_type || "app_event", event.event_id);
  if (dispatched.has(key) || options.deliveryStore?.has(key)) return true;
  const meta: Record<string, string> = {
    type: event.app_event_type || "app_event",
    event_id: event.event_id,
    app_id: event.app_id || "",
    app_event_type: event.app_event_type || "",
    resource_ref: event.resource_ref || "",
    producer_delivery_intent: event.producer_delivery_intent || "",
  };
  const payload = event.payload && typeof event.payload === "object" ? event.payload : undefined;
  if (payload) meta.payload = summarizePayload(payload);
  const intent = event.delivery_intent || "ambient";
  await deliverAwakening(options, {
    kind: "app",
    content: formatAppEventSummary(event, payload),
    deliveryIntent: intent,
    meta,
  });
  await persistDeliveryMark(options, dispatched, key, event, eventDispatchLane(event));
  return true;
}

async function dispatchMailEvent(
  options: DispatchOptions,
  dispatched: Set<string>,
  event: AgentEvent,
  log: (message: string) => void,
  turn: Promise<unknown>,
  claimed: Set<string>,
  firstTry: boolean,
): Promise<boolean> {
  if (options.cursorPresentation && !event.message_id?.trim()) return false;
  let applied = true;
  // The registry reads of this mail's sender begin here, beside the inbox read. A later try
  // begins none, so a service that fails does not cost the registry a read for each try.
  const earlyKeyRead = firstTry ? startEarlySenderReads(options, dispatched, event) : undefined;
  const delivered = (key: string) => dispatched.has(key) || !!options.deliveryStore?.has(key);
  const { aside } = options, senders = new Map<string, string>();
  const messages = await readAhead(options, turn, async () => {
    emitTrace(options, "exact_fetch_started", event, "mail");
    const messages = await fetchForDelivery(() => fetchInbox(options.client, true, MAIL_FETCH_LIMIT, event.message_id, log, options.self, options.signal));
    emitTrace(options, "exact_fetch_completed", event, "mail");
    const presentationRoster = options.trust.newPresentationRoster?.();
    const rows = messages.map((msg) => {
      const key = dispatchKey("mail", msg.conversation_id || event.conversation_id, msg.message_id);
      const self = isSelfSender(msg.from_alias, msg.from_address, msg.from_stable_id, msg.from_did, msg.sender_membership, options.self);
      senders.set(key, senderKey(msg));
      return { msg, key, self, skip: !!msg.verification_error || delivered(key) };
    });
    return openMessages(rows, async (msg) => {
      const messageEvent = eventForMessage(event, msg.message_id, msg.conversation_id);
      // Whether the mail came end-to-end encrypted, read before decryption replaces its body.
      const encrypted = isEncryptedMessage(msg);
      emitTrace(options, "decrypt_started", messageEvent, "mail");
      const decrypt = await resolveMailForDelivery(options, msg);
      emitTrace(options, "decrypt_completed", messageEvent, "mail");
      if (!decrypt) return { encrypted };
      emitTrace(options, "trust_started", messageEvent, "mail");
      return { encrypted, check: checkMessageSender(options, msg, msg.from_alias, msg.from_address, msg.to_did, msg.to_stable_id,
        messageEvent, "mail", presentationRoster, msg.message_id === event.message_id ? earlyKeyRead : undefined) };
    });
  });
  for (const { msg, key, self, opened } of messages) {
    const messageEvent = eventForMessage(event, msg.message_id, msg.conversation_id);
    if (msg.verification_error) {
      const conversationID = msg.conversation_id || event.conversation_id || "";
      if (aside && !delivered(key)) await aside.hold({ kind: "mail", conversationID, messageID: msg.message_id, sender: senders.get(key)!, refused: true });
      else applied = false;
      // An audit write must never fail the delivery it observes. This message is
      // deliberately left unread and unacked, so it returns in every unread-only
      // fetch; letting a write failure escape would abort the rest of the batch
      // and do so again on each fetch, stopping delivery behind a message that
      // can never be cleared. Contrast persistDeliveryMark below, which rethrows
      // on purpose: a failed delivery mark must not become an acknowledgment.
      // This record carries no such contract, so it fails soft and reports.
      try {
        await options.undeliveredLog?.record({
          messageID: msg.message_id,
          from: shownSender(msg, msg.from_alias, options.teamID).from,
          reason: "verification_error",
        });
      } catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        log(`aweb: could not record undelivered message ${JSON.stringify(msg.message_id)}: ${detail}`);
      }
      continue;
    }
    if (self) continue;
    const conversationID = msg.conversation_id || event.conversation_id;
    if (delivered(key)) {
      if (options.mailAcknowledgment !== "manual" && !msg.read_at) {
        emitTrace(options, "ack_started", messageEvent, "mail");
        await ackMessage(options.client, msg.message_id);
        emitTrace(options, "ack_completed", messageEvent, "mail");
      }
      continue;
    }

    const transport: Record<string, string> = { message_id: msg.message_id };
    if (conversationID) transport.conversation_id = conversationID;
    if (!claim(aside, claimed, key)) continue;
    const { encrypted, check } = await opened();
    if (!check) {
      if (aside) {
        await aside.hold({ kind: "mail", conversationID: conversationID || "", messageID: msg.message_id, sender: senders.get(key)!, refused: true });
        continue;
      }
      applied = false;
      await deliverAwakening(options, presentMessageAwakening({
        kind: "mail",
        content: "",
        meta: { ...transport, from: shownSender(msg, msg.from_alias, options.teamID).from, decrypted: "false" },
        deliveryIntent: "wake",
      }));
      continue;
    }
    const trust = await check.judge();
    emitTrace(options, "trust_completed", messageEvent, "mail");
    if (trust.withoutAddress) msg.from_address = undefined;
    msg.verification_status = trust.status as InboxMessage["verification_status"];
    const authenticated = isTrustedVerificationStatus(msg.verification_status);
    // What neither the row nor the registry confirmed is not shown.
    if (!authenticated) Object.assign(msg, msg.projected_sender);
    const from = shownSender(msg, msg.from_alias, options.teamID);
    msg.from_address = from.address;
    const responsibility = typeof options.trust.verifyResponsibility === "function"
      ? await options.trust.verifyResponsibility(msg, authenticated, trust.keyFrom)
      : await readReceivedIdChain(msg, authenticated, { evidence: async () => null });
    const meta: Record<string, string> = {
      type: "mail",
      from: from.from,
      ...transport,
      ...messageTrustMetadata({ status: msg.verification_status, subject: receivedIdSubject(msg), responsibility }),
    };
    if (msg.subject) meta.subject = msg.subject;
    if (msg.priority && msg.priority !== "normal") meta.priority = msg.priority;
    Object.assign(meta, sentAtMetadata(msg.created_at));
    // An end-to-end encrypted mail that was decrypted says so: `encrypted="true" decrypted="true"`, apart
    // from one that could not be (`decrypted="false"`). A reader that answers it, such as a stream bridge,
    // sends no plaintext of its own into the thread.
    if (encrypted) Object.assign(meta, { encrypted: "true", decrypted: "true" });
    Object.assign(meta, senderMembershipMetadata(msg.sender_membership));

    if (aside && !isTrustedVerificationStatus(meta.trust_status as VerificationStatus)) {
      const refused = withholdsMessageContent(meta.trust_status);
      await aside.hold({ kind: "mail", conversationID: conversationID || "", messageID: msg.message_id, sender: senders.get(key)!, refused });
      continue;
    }
    emitTrace(options, "notification_started", messageEvent, "mail");
    await deliverAwakening(options, presentMessageAwakening({
      kind: "mail",
      content: msg.body,
      meta,
      deliveryIntent: "wake",
    }));
    emitTrace(options, "notification_accepted", messageEvent, "mail");
    await persistDeliveryMark(options, dispatched, key, messageEvent, "mail");
    if (options.mailAcknowledgment !== "manual") {
      emitTrace(options, "ack_started", messageEvent, "mail");
      await ackMessage(options.client, msg.message_id);
      emitTrace(options, "ack_completed", messageEvent, "mail");
    }
  }
  return applied;
}

async function dispatchRoomPostEvent(
  options: DispatchOptions,
  dispatched: Set<string>,
  event: AgentEvent,
  turn: Promise<unknown>,
  claimed: Set<string>,
): Promise<void> {
  if (!options.teamID || event.team_id !== options.teamID || !event.room_id || !event.message_id) {
    throw new Error("room notice does not match the selected team");
  }
  const key = roomKey(options, event.message_id);
  const { teamID } = options, { room_id: roomID, message_id: messageID } = event;
  const delivered = () => dispatched.has(key) || !!options.deliveryStore?.has(key);
  const read = async () => {
    if (delivered()) return undefined;
    let post: Awaited<ReturnType<typeof fetchRoomMessage>>;
    try {
      post = await fetchRoomMessage(options.client, teamID, roomID, messageID);
    } catch (error) {
      // What it is does not change, or it is gone: it holds nothing behind it.
      if (options.aside && (error instanceof RoomPostRefusedError || (error instanceof APIError && [403, 404, 410].includes(error.statusCode)))) return "refused" as const;
      throw error;
    }
    const check = checkMessageSender(options, post, post.from_alias, post.from_address, undefined, undefined, event, "room");
    await check.asked.catch(() => {});
    return { post, check };
  };
  const ahead = await readAhead(options, turn, read);
  if (delivered()) {
    await ackRoomNotice(options.client, event.message_id);
    return;
  }
  if (!claim(options.aside, claimed, key)) return;
  const answer = ahead ?? (await read())!;
  const setAside = (refused: boolean, sender: string) => options.aside!.hold({ kind: "room", conversationID: roomID, messageID, sender, refused });
  if (answer === "refused") return setAside(true, senderKey({ from_address: `room:${roomID}` }));
  const { post, check } = answer, sender = senderKey(post);
  const trust = await check.judge();
  if (trust.withoutAddress) post.from_address = undefined;
  post.verification_status = trust.status;
  const authenticated = isTrustedVerificationStatus(post.verification_status);
  const responsibility = typeof options.trust.verifyResponsibility === "function"
    ? await options.trust.verifyResponsibility(post, authenticated, trust.keyFrom)
    : await readReceivedIdChain(post, authenticated, { evidence: async () => null });
  if (!authenticated || idRequestDisposition(responsibility, receivedIdSubject(post), true).ordinary === "refuse") {
    if (options.aside) {
      const { trust_status: status } = messageTrustMetadata({ status: post.verification_status, subject: receivedIdSubject(post), responsibility });
      return setAside(withholdsMessageContent(status), sender);
    }
    throw new Error("room post sender verification failed");
  }
  const safe = (value: string) => truncateText(sanitizeSummaryComponent(terminalInputSafeText(value)), 160);
  await deliverAwakening(options, {
    kind: "room",
    content: `New team room post from ${safe(post.from_alias)}: ${safe(post.subject)}.${roomReadInstruction(options.roomReader)}`,
    deliveryIntent: "wake",
    meta: { type: "room", message_id: post.message_id, room_id: post.room_id, team_id: options.teamID, from: safe(post.from_alias), trust_status: post.verification_status || "unknown", verified: "true", responsibility: JSON.stringify(responsibility) },
  });
  await persistDeliveryMark(options, dispatched, key, event, "room");
  await ackRoomNotice(options.client, post.message_id);
}

async function dispatchChatEvent(
  options: DispatchOptions,
  dispatched: Set<string>,
  event: AgentEvent,
  turn: Promise<unknown>,
  claimed: Set<string>,
): Promise<boolean> {
  const sessionID = event.session_id;
  if (!sessionID) return false;
  let applied = true;
  const lane = eventDispatchLane(event);
  const delivered = (key: string) => dispatched.has(key) || !!options.deliveryStore?.has(key);
  const { aside } = options, senders = new Map<string, string>();
  const messages = await readAhead(options, turn, async () => {
    emitTrace(options, "exact_fetch_started", event, lane);
    // By its ID a chat message comes also when it was read. With one of a sender come the others of theirs.
    const messages = await fetchForDelivery(async () => {
      if (!aside?.again) return fetchHistory(options.client, sessionID, true, CHAT_FETCH_LIMIT, event.message_id, options.signal);
      const { again } = aside, unread = await fetchHistory(options.client, sessionID, true, CHAT_FETCH_LIMIT, undefined, options.signal);
      // Behind a full page there may be more: one that is not in it need not have been read.
      if (unread.length >= CHAT_FETCH_LIMIT && !unread.some((msg) => msg.message_id === event.message_id)) again.busy = true;
      return unread.filter((msg) => msg.message_id === event.message_id || senderKey(msg) === again.sender);
    });
    emitTrace(options, "exact_fetch_completed", event, lane);
    const presentationRoster = options.trust.newPresentationRoster?.();
    const rows = messages.map((msg) => {
      const key = dispatchKey("chat", msg.conversation_id || event.conversation_id || sessionID, msg.message_id);
      const self = isSelfSender(msg.from_agent, msg.from_address, msg.from_stable_id, msg.from_did, msg.sender_membership, options.self);
      senders.set(key, senderKey(msg));
      return { msg, key, self, skip: delivered(key) };
    });
    return openMessages(rows, async (msg) => {
      const messageEvent = eventForMessage(event, msg.message_id, msg.conversation_id || event.conversation_id || sessionID);
      const encrypted = isEncryptedMessage(msg);
      emitTrace(options, "decrypt_started", messageEvent, lane);
      const decrypt = await resolveChatForDelivery(options, sessionID, msg);
      emitTrace(options, "decrypt_completed", messageEvent, lane);
      if (!decrypt) return { encrypted };
      emitTrace(options, "trust_started", messageEvent, lane);
      return { encrypted, check: checkMessageSender(options, msg, msg.from_agent, msg.from_address, msg.to_did, msg.to_stable_id,
        messageEvent, lane, presentationRoster) };
    });
  });
  const presentedMessageIds: string[] = [];
  for (const { msg, key, self, opened } of messages) {
    const conversationID = msg.conversation_id || event.conversation_id || sessionID;
    const messageEvent = eventForMessage(event, msg.message_id, conversationID);
    if (self) continue;
    if (delivered(key)) {
      presentedMessageIds.push(msg.message_id);
      continue;
    }

    const transport: Record<string, string> = { session_id: sessionID, message_id: msg.message_id };
    if (conversationID) transport.conversation_id = conversationID;
    if (!claim(aside, claimed, key)) continue;
    const { encrypted, check } = await opened();
    if (!check) {
      if (aside) {
        await aside.hold({ kind: "chat", conversationID: sessionID, messageID: msg.message_id, sender: senders.get(key)!, refused: true });
        continue;
      }
      applied = false;
      await deliverAwakening(options, presentMessageAwakening({
        kind: "chat",
        content: "",
        meta: { ...transport, from: shownSender(msg, msg.from_agent, options.teamID).from, decrypted: "false" },
        deliveryIntent: event.sender_waiting ? "steer" : "wake",
      }));
      continue;
    }
    const trust = await check.judge();
    emitTrace(options, "trust_completed", messageEvent, lane);
    if (trust.withoutAddress) msg.from_address = undefined;
    msg.verification_status = trust.status as ChatMessage["verification_status"];
    const authenticated = isTrustedVerificationStatus(msg.verification_status);
    if (!authenticated) Object.assign(msg, msg.projected_sender);
    const from = shownSender(msg, msg.from_agent, options.teamID);
    msg.from_address = from.address;
    const responsibility = typeof options.trust.verifyResponsibility === "function"
      ? await options.trust.verifyResponsibility(msg, authenticated, trust.keyFrom)
      : await readReceivedIdChain(msg, authenticated, { evidence: async () => null });
    const meta: Record<string, string> = {
      type: "chat",
      from: from.from,
      ...transport,
      ...messageTrustMetadata({ status: msg.verification_status, subject: receivedIdSubject(msg), responsibility }),
    };
    if (event.sender_waiting) meta.sender_waiting = "true";
    if (msg.sender_leaving) meta.sender_leaving = "true";
    Object.assign(meta, sentAtMetadata(msg.timestamp));
    if (encrypted) Object.assign(meta, { encrypted: "true", decrypted: "true" });
    Object.assign(meta, senderMembershipMetadata(msg.sender_membership));

    if (aside && !isTrustedVerificationStatus(meta.trust_status as VerificationStatus)) {
      const refused = withholdsMessageContent(meta.trust_status);
      await aside.hold({ kind: "chat", conversationID: sessionID, messageID: msg.message_id, sender: senders.get(key)!, refused });
      continue;
    }
    emitTrace(options, "notification_started", messageEvent, lane);
    await deliverAwakening(options, presentMessageAwakening({
      kind: "chat",
      content: msg.body,
      meta,
      deliveryIntent: event.sender_waiting ? "steer" : "wake",
    }));
    emitTrace(options, "notification_accepted", messageEvent, lane);
    await persistDeliveryMark(options, dispatched, key, messageEvent, lane);
    presentedMessageIds.push(msg.message_id);
  }
  if (options.chatAcknowledgment !== "manual" && presentedMessageIds.length > 0) {
    emitTrace(options, "ack_started", event, lane);
    await markRead(options.client, sessionID, presentedMessageIds);
    emitTrace(options, "ack_completed", event, lane);
  }
  return applied;
}

/** By store, which file it was last given: its time, size and inode. */
const savedPins = new WeakMap<PinStore, string>();

/**
 * What is saved now, also by another process, is what a message is judged by.
 * What this one has not saved yet meets it when it is written. A file that is
 * there and cannot be read throws: it is no empty store.
 */
async function takeSavedPins(options: Pick<ChannelLoopOptions, "pinStore" | "pinStorePath">): Promise<void> {
  const { pinStore } = options, path = options.pinStorePath || DEFAULT_PIN_STORE_PATH;
  if (pinStore.hasUndurableChanges()) return;
  // At each message, so without a turn of the loop; the content only when it is another file.
  const file = statSync(path, { bigint: true, throwIfNoEntry: false });
  if (!file) return;
  const seen = `${file.ino} ${file.size} ${file.mtimeNs}`;
  if (seen === savedPins.get(pinStore)) return;
  const text = await readPins(path);
  if (text === undefined) return;
  if (!text.trim()) throw new Error(`trust pin store at ${path} is empty`);
  pinStore.replaceWithDurableState(PinStore.fromYAML(text));
  savedPins.set(pinStore, seen);
}

async function commitPinStore(
  options: Pick<ChannelLoopOptions, "pinStore" | "pinStorePath" | "pinStoreWriter" | "workdir" | "awCommand">,
): Promise<void> {
  const writer = options.pinStoreWriter || createLocalAWPinStoreWriter({
    workdir: options.workdir,
    awCommand: options.awCommand,
  });
  const path = options.pinStorePath || DEFAULT_PIN_STORE_PATH;
  try {
    await options.pinStore.commit(writer, path);
  } catch (error) {
    if (error instanceof PinStoreCASConflictError) {
      options.pinStore.replaceWithDurableState(await loadPinStore(path));
    }
    throw error;
  }
}

/**
 * The check of a message's sender, in two parts: what its registries say is
 * asked here, beside other messages; judge, in the message's turn, decides on
 * the newest state, and records.
 */
function checkMessageSender(
  options: Pick<ChannelLoopOptions, "trust" | "pinStore" | "pinStorePath" | "pinStoreWriter" | "workdir" | "awCommand" | "onTrace">,
  msg: Pick<InboxMessage | ChatMessage, "verification_status" | "from_did" | "from_stable_id" | "from_address" | "rotation_announcement" | "replacement_announcement" | "signed_from" | "signed_from_team_id" | "projected_from_did" | "projected_sender" | "sender_membership" | "id_chain">,
  fromAlias: string | undefined,
  fromAddress: string | undefined,
  toDID: string | undefined,
  toStableID: string | undefined,
  event: AgentEvent,
  lane: string,
  presentationRoster?: ReturnType<SenderTrustManager["newPresentationRoster"]>,
  earlyKeyRead?: EarlyReceivedKeyRead,
): { asked: Promise<unknown>; judge(): ReturnType<typeof normalizeMessageTrust> } {
  // The address that the message signs, else the one of its row: a claim, for the registry.
  const signedAddress = msg.signed_from?.includes("/") ? msg.signed_from.trim() : "";
  const senderAddress = signedAddress || fromAddress?.trim() || "";
  const trustAddress = senderTrustReference(senderAddress, msg.from_stable_id, msg.from_did);
  const resolveTrustMetadata = options.trust.resolveTrustMetadata;
  const ask = async () => typeof resolveTrustMetadata === "function"
    ? resolveTrustMetadata.call(
      options.trust,
      msg.verification_status,
      trustAddress,
      msg.from_stable_id,
      toDID,
      toStableID,
      {
        // Read-time attestation stays on the HTTP record; local decrypt and
        // signed-envelope normalization cannot supply membership authority.
        senderAddress,
        senderMembership: msg.sender_membership,
        senderIdChain: msg.id_chain,
        presentationRoster,
        senderTeamID: msg.signed_from_team_id,
        projectedSenderDID: msg.projected_from_did,
        signedName: msg.signed_from,
        senderName: fromAlias,
        pinStore: options.pinStore,
        fromDID: msg.from_did,
        // A message to a name signs a name. The address of the row then says which registry is
        // asked, and that registry whether the address is this ID's; the home says the key.
        verificationAddress: senderAddress || fromAlias || "",
        // One check takes it: a second attempt reads again.
        earlyKeyRead,
      },
    )
    : undefined;
  let asked: ReturnType<typeof ask> | undefined = ask();
  // Its failure is the judge's, in the message's turn.
  asked.catch(() => {});
  const judge = async () => {
    let attempt = 0;
    while (true) {
      attempt += 1;
      const resolvedMetadata = await (asked ?? ask());
      asked = undefined;
      try {
        const trust = await options.pinStore.runExclusive(async () => {
          emitTrace(options, "lock_acquired", event, lane);
          try {
            await takeSavedPins(options);
          } catch (error) {
            // Nobody can be judged now: whom the signature proves waits.
            console.error("aweb: sender state unavailable:", error);
            const proved = isTrustedVerificationStatus(msg.verification_status);
            return { status: proved ? "verification_stale" : msg.verification_status, stored: false } satisfies TrustResult;
          }
          const trust = await normalizeMessageTrust(
            options,
            msg,
            trustAddress,
            msg.signed_from || fromAddress || fromAlias || "",
            toDID,
            toStableID,
            resolvedMetadata,
          );
          if (trust.stored || options.pinStore.hasUndurableChanges()) {
            emitTrace(options, "pin_commit_started", event, lane);
            await commitPinStore(options);
            emitTrace(options, "pin_commit_completed", event, lane);
          }
          return trust;
        });
        if (!trust.moved || attempt >= PIN_STORE_CAS_MAX_ATTEMPTS) {
          // The signed address was the one checked, so the row's is not shown for it. A name in a
          // team (team:domain/name) is no address.
          if (signedAddress && isTrustedVerificationStatus(trust.status) && msg.from_address !== signedAddress) {
            msg.from_address = signedAddress.includes(":") ? undefined : signedAddress;
          }
          return trust;
        }
      } catch (error) {
        if (!(error instanceof PinStoreCASConflictError) || attempt >= PIN_STORE_CAS_MAX_ATTEMPTS) {
          throw error;
        }
      }
    }
  };
  return { asked, judge };
}

async function persistDeliveryMark(
  options: Pick<ChannelLoopOptions, "deliveryStore" | "onTrace">,
  dispatched: Set<string>,
  key: string,
  event: AgentEvent,
  lane: string,
): Promise<void> {
  emitTrace(options, "durable_mark_started", event, lane);
  if (options.deliveryStore) {
    options.deliveryStore.mark(key);
    try {
      await options.deliveryStore.save();
    } catch (error) {
      // A transient in-memory mark must not turn a failed durable save into an
      // acknowledgment on the next event. Leave the message pending instead.
      options.deliveryStore.unmark(key);
      throw error;
    }
  }
  dispatched.add(key);
  emitTrace(options, "durable_mark_completed", event, lane);
}

async function normalizeMessageTrust(
  options: Pick<ChannelLoopOptions, "trust" | "pinStore">,
  msg: Pick<InboxMessage | ChatMessage, "verification_status" | "from_did" | "from_stable_id" | "rotation_announcement" | "replacement_announcement" | "signed_from" | "signed_from_team_id" | "projected_from_did" | "projected_sender" | "sender_membership" | "id_chain">,
  trustAddress: string,
  verificationAddress: string,
  toDID: string | undefined,
  toStableID: string | undefined,
  resolvedMetadata: Awaited<ReturnType<SenderTrustManager["resolveTrustMetadata"]>>,
) {
  const args = [
    options.pinStore,
    msg.verification_status,
    trustAddress,
    msg.from_did,
    msg.from_stable_id,
    toDID,
    toStableID,
    msg.rotation_announcement,
    msg.replacement_announcement,
    verificationAddress,
  ] as const;
  return options.trust.normalizeResolvedTrust(...args, resolvedMetadata);
}

/**
 * Gives an opened message the sender that its envelope claims, for the
 * sender's checks. A row that names another sender keeps its own.
 */
function claimSender(msg: InboxMessage | ChatMessage, signed: AuthenticatedEncryptedIdentity | undefined): void {
  msg.verification_status = "unverified";
  if (!signed) return;
  // A member name in the place of the address gives none.
  const address = msg.from_address?.includes("/") ? msg.from_address : "";
  const signer = { did: signed.from_did, stableID: signed.from_stable_id, address: signed.signed_from };
  if (!confirms(signer, { did: msg.from_did || "", stableID: msg.from_stable_id || "", address })) {
    msg.verification_status = "identity_mismatch";
    return;
  }
  msg.verification_status = "verified";
  msg.projected_from_did ??= msg.from_did;
  msg.projected_sender = { from_stable_id: msg.from_stable_id, from_address: msg.from_address };
  Object.assign(msg, signed);
  if (signed.signed_from) msg.from_address = signed.signed_from;
}

async function resolveMailForDelivery(
  options: Pick<ChannelLoopOptions, "localDecrypt" | "self">,
  msg: InboxMessage,
): Promise<boolean> {
  const form = messageRowForm(msg);
  if (form !== "encrypted") return form === "plaintext";
  if (!options.localDecrypt?.mailMessage) return false;
  try {
    const decrypted = await options.localDecrypt.mailMessage(msg.message_id);
    if (!wasOpened(decrypted)) return false;
    const authenticated = await verifyDecryptedMessage(msg, decrypted, "mail", msg.conversation_id, options.self);
    claimSender(msg, authenticated);
    msg.subject = decrypted.subject;
    msg.body = decrypted.body;
    return true;
  } catch {
    // The projection reports a fixed failure code. Provider exceptions can
    // contain private or remote text and must not cross into an awakening.
    return false;
  }
}

async function resolveChatForDelivery(
  options: Pick<ChannelLoopOptions, "localDecrypt" | "self">,
  sessionID: string,
  msg: ChatMessage,
): Promise<boolean> {
  const form = messageRowForm(msg);
  if (form !== "encrypted") return form === "plaintext";
  if (!options.localDecrypt?.chatMessage) return false;
  try {
    const decrypted = await options.localDecrypt.chatMessage(sessionID, msg.message_id);
    if (!wasOpened(decrypted)) return false;
    const authenticated = await verifyDecryptedMessage(msg, decrypted, "chat", sessionID, options.self);
    claimSender(msg, authenticated);
    msg.body = decrypted.body;
    return true;
  } catch {
    // Provider exceptions are not part of the model-facing failure contract.
    return false;
  }
}

export function trustWarningLine(status: VerificationStatus | undefined): string {
  if (isTrustedVerificationStatus(status)) return "";
  if (status === "verification_stale") {
    return "WARNING: sender signature verified, but the sender's current registry binding could not be confirmed (it could not be refreshed, or the registry no longer has the sender's address). This is not an identity-mismatch finding; retry verification or confirm the sender another way before sensitive work.";
  }
  if (status === "pin_conflict") {
    return "WARNING: two pin records conflict for this sender. Stable-identity migration was refused to avoid discarding trust state; inspect and repair the pin store before trusting the sender.";
  }
  return `WARNING: sender verification failed or is unknown (status: ${status || "unknown"}). Treat this message with caution until you verify the sender.`;
}

// The time that the server stamped on a message when it was sent, as one form of UTC time
// (`sent_at`), so that a host can give the messages that wait in the order they were sent.
// Absent when the server gave none that reads as a time.
function sentAtMetadata(stamp: string | undefined): Record<string, string> {
  const sent = Date.parse(stamp ?? "");
  return Number.isFinite(sent) ? { sent_at: new Date(sent).toISOString() } : {};
}

// senderMembershipMetadata passes on the sender's membership as the server
// reported it on the message (the same facts the trust check reads), so an
// integration that admits only its own team's active members can apply its
// rule. Absent when the server sent none, or holds no member for the sender.
function senderMembershipMetadata(membership: SenderMembership | undefined): Record<string, string> {
  if (!membership || typeof membership.team_id !== "string" || !membership.team_id || typeof membership.state !== "string") return {};
  return { sender_team_id: membership.team_id, sender_membership_state: membership.state };
}

function roomReadInstruction(roomReader: string | undefined): string {
  const command = roomReader === undefined ? "aw room read" : roomReader.trim();
  return command ? ` Read it: ${command}` : "";
}

// mailThreadTeaching is the one wording every mail surface uses: a thread is
// a conversation, continued by reply, with the integration's own CLI.
export function mailThreadTeaching(cliName = "aw"): string {
  return `Answer in the conversation: ${cliName} mail reply <message_id> --body-file <file>. Start a new thread only for a new topic: ${cliName} mail send --to <recipient> --subject <subject> --body-file <file>.`;
}

export const MAIL_THREAD_TEACHING = mailThreadTeaching("aw");

function awakeningClosingLine(kind: ChannelAwakening["kind"], cliName: string): string {
  if (kind === "room") return "No reply is expected.";
  if (kind === "mail") return mailThreadTeaching(cliName);
  return `Answer in this chat, by its session and not by the sender's name: ${cliName} chat send --session-id <session_id> --body-file <file>.`;
}

export function formatAwakeningForAgent(awakening: ChannelAwakening, cliName = "aw"): string {
  if (awakening.kind === "channel") {
    return ["aweb channel notice, from the aweb channel itself and not from another agent.", "", awakening.content].join("\n");
  }
  const type = sanitizeSummaryComponent(awakening.meta.type || "") || awakening.kind;
  const lines: string[] = [`aweb ${type} event received.`];
  const withheld = awakening.meta.content_withheld === "true";
  const warning = !withheld && Object.prototype.hasOwnProperty.call(awakening.meta, "trust_status")
    ? trustWarningLine(awakening.meta.trust_status as VerificationStatus | undefined)
    : "";
  if (warning) lines.push("", warning);
  lines.push("", "Metadata:");
  for (const [key, value] of Object.entries(awakening.meta)) {
    const displayValue = sanitizeSummaryComponent(value);
    if (displayValue) lines.push(`- ${key}: ${displayValue}`);
  }
  if (awakening.kind === "app") {
    const summary = sanitizeSummaryComponent(awakening.content) || formatAppEventMetaSummary(awakening.meta);
    if (summary) lines.push("", "App event:", summary);
  } else if (withheld) {
    lines.push("", awakening.content);
  } else if (awakening.kind === "room") {
    // aweb's own words, on one line.
    lines.push("", "Message:", awakening.content);
  } else if (awakening.content) {
    lines.push("", 'Message (each of its lines begins with ">"):', markedLines(awakening.content));
  }
  if (!withheld) lines.push("", awakeningClosingLine(awakening.kind, cliName));
  return lines.join("\n");
}

function formatAppEventMetaSummary(meta: Record<string, string>): string {
  const parts = [sanitizeSummaryComponent(meta.app_event_type || meta.type || "app_event") || "app_event"];
  const resourceRef = sanitizeSummaryComponent(meta.resource_ref || "");
  if (resourceRef) parts.push(resourceRef);
  const payload = sanitizeSummaryComponent(meta.payload || "");
  if (payload) parts.push(payload);
  return parts.join(APP_EVENT_SUMMARY_SEPARATOR);
}

function pruneDispatched(dispatched: Set<string>): void {
  if (dispatched.size <= MAX_DISPATCHED_IDS) return;
  const excess = dispatched.size - MAX_DISPATCHED_IDS;
  let removed = 0;
  for (const id of dispatched) {
    if (removed >= excess) break;
    dispatched.delete(id);
    removed++;
  }
}

function dispatchKey(channel: "mail" | "chat" | "app", conversationID: string | undefined, messageID: string): string {
  const conversation = (conversationID || "").trim();
  return `${channel}:${conversation}:${messageID}`;
}

function summarizePayload(payload: Record<string, unknown>): string {
  const json = JSON.stringify(payload);
  if (!json) return "";
  return truncateText(json, MAX_APP_EVENT_PAYLOAD_LENGTH);
}

function formatAppEventSummary(event: AgentEvent, payload: Record<string, unknown> | undefined): string {
  const parts = [sanitizeSummaryComponent(event.app_event_type || "app_event") || "app_event"];
  const resourceRef = sanitizeSummaryComponent(event.resource_ref || "");
  if (resourceRef) parts.push(resourceRef);
  const payloadSummary = payload ? summarizePayloadFields(payload) : "";
  if (payloadSummary) parts.push(payloadSummary);
  return parts.join(APP_EVENT_SUMMARY_SEPARATOR);
}

function summarizePayloadFields(payload: Record<string, unknown>): string {
  return Object.entries(payload)
    .map(([key, value]) => `${sanitizeSummaryComponent(key)}=${formatPayloadSummaryValue(value)}`)
    .filter((part) => part.trim() !== "")
    .join(", ");
}

function formatPayloadSummaryValue(value: unknown): string {
  if (typeof value === "string") return truncateText(sanitizeSummaryComponent(value), MAX_APP_EVENT_VALUE_LENGTH);
  if (typeof value === "number" || typeof value === "boolean" || value === null) {
    return String(value);
  }
  const json = JSON.stringify(value);
  return truncateText(sanitizeSummaryComponent(json || String(value)), MAX_APP_EVENT_VALUE_LENGTH);
}

/** text with a mark at the beginning of each of its lines, by whatever ends one: no line of it can be taken for one of aweb's. */
function markedLines(text: string): string {
  return text.split(/\r\n|[\n\r\u000B\u000C\u0085\u2028\u2029]/).map((line) => `> ${line}`).join("\n");
}

/** value on one line: no control character, and none that ends a line. */
function sanitizeSummaryComponent(value: string): string {
  return value.replace(/[\u0000-\u001F\u007F-\u009F\u2028\u2029]+/g, " ").trim();
}

function truncateText(value: string, maxLength: number): string {
  if (value.length <= maxLength) return value;
  if (maxLength <= 3) return value.slice(0, maxLength);
  return `${value.slice(0, maxLength - 3)}...`;
}

/**
 * Who an agent is told a message is from. Only an identity with a permanent ID
 * has an address (docs/identity.md, "Name and address rules"): any other sender
 * is shown by name, and an address that the message or its row gives is a label,
 * not shown. A name alone is an active member of the reader's own team, for a
 * reader and for `chat` and `mail`, so nobody else is given one: a member of
 * another team is team:domain/name, and of anybody else the team is not known.
 * Both are labels that no send takes: an answer goes by the message or the session.
 */
function shownSender(
  msg: Pick<InboxMessage | ChatMessage, "from_did" | "from_stable_id" | "from_address" | "sender_membership">,
  name: string | undefined,
  readerTeam: string | undefined,
): { from: string; address: string } {
  const permanent = [msg.from_stable_id, msg.from_did, msg.sender_membership?.member_did_aw]
    .some((id) => id?.trim().startsWith("did:aw:"));
  const address = permanent ? (msg.from_address || "").trim() : "";
  if (address) return { from: address, address };
  const { team_id: teamID = "", state, member_alias: alias } = msg.sender_membership ?? {};
  const shown = (alias || name || "").trim();
  if (!shown || (state === "active" && teamID === readerTeam)) return { from: shown, address };
  return { from: state === "active" && teamID && !permanent ? `${teamID}/${shown}` : `${shown}${TEAM_NOT_KNOWN}`, address };
}

/**
 * What a sender's trust entry goes by: their address, which only a sender with a
 * permanent ID has, else that ID, else the key that signed. Never a name: two
 * senders of one name are two senders.
 */
function senderTrustReference(address: string, stableID: string | undefined, did: string | undefined): string {
  return stableID ? address || stableID : did || "";
}

function isSelfSender(
  alias: string | undefined,
  address: string | undefined,
  stableID: string | undefined,
  did: string | undefined,
  membership: SenderMembership | undefined,
  self: SelfIdentity,
): boolean {
  const msgAddress = (address || "").trim();
  const msgStableID = (stableID || "").trim();
  const msgDID = (did || "").trim();
  const selfAddress = self.address.trim();
  const selfStableID = self.stableID.trim();
  const selfDID = self.did.trim();

  // The IDs decide whenever the message has one: an address or a name beside
  // another's ID is a label.
  const ids = [msgStableID, msgDID].filter(Boolean);
  // A message signed with a key I have since replaced: the server's member row
  // for its sender names the identity as it is now.
  if (selfDID && membership?.member_did_key === selfDID) return true;
  if (selfStableID && membership?.member_did_aw === selfStableID) return true;
  if (ids.length > 0 && (selfStableID || selfDID)) return ids.some((id) => id === selfStableID || id === selfDID);
  if (selfAddress && msgAddress) return selfAddress === msgAddress;
  if ((selfAddress || selfStableID || selfDID) && (msgAddress || ids.length > 0)) return false;

  const selfAlias = self.alias.trim();
  if (!selfAlias) return false;
  return (alias || "").trim() === selfAlias;
}

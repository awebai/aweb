// A standing seat's channel: the seat's pinned aweb client runs the channel
// (`aweb channel stdio`: its one resolver, its verified binding, its stores and
// its presence), and the Claude Code standing edition (packages/channel-standing)
// relays what it writes to Claude. The relay keeps no copy of the client's home selection or binding checks, and never
// falls back to aw or ./.aw.
import { spawn } from "node:child_process";
import { isAbsolute } from "node:path";
import { createInterface } from "node:readline";
import type { ChannelAwakening } from "./channel.js";
import { channelInstructions, externalDeliveryInstructions, type ChannelCLI } from "./channel_instructions.js";
import { handleClaudeStreamState } from "./claude_channel.js";
import { parseStdioLine } from "./stdio_wire.js";

export interface StandingSeat {
  /** The seat's standing home, as the framework selected it. */
  identityHome: string;
  /** The pinned aweb client, as the framework bound it. */
  client: string;
}

/** How the instructions name the pinned client: the variable the session holds it in. */
export const STANDING_CLI: ChannelCLI = { command: `"$AWEB_STANDING_CLIENT"`, label: `the aweb client at "$AWEB_STANDING_CLIENT"` };

export function standingChannelInstructions(): string {
  return channelInstructions(STANDING_CLI);
}

export function standingExternalDeliveryInstructions(): string {
  return externalDeliveryInstructions(STANDING_CLI);
}

/**
 * The standing seat a plugin serves, or null when none is selected.
 * The seat is both AWEB_STANDING_IDENTITY_HOME and AWEB_STANDING_CLIENT, as
 * absolute paths; one without the other is refused, never completed from aw.
 */
export function selectStandingSeat(env: NodeJS.ProcessEnv): StandingSeat | null {
  const identityHome = env.AWEB_STANDING_IDENTITY_HOME || "";
  const client = env.AWEB_STANDING_CLIENT || "";
  if (!identityHome && !client) return null;
  if (!identityHome) throw new Error("AWEB_STANDING_CLIENT is set without AWEB_STANDING_IDENTITY_HOME: a standing seat needs both");
  if (!client) throw new Error("AWEB_STANDING_IDENTITY_HOME is set without AWEB_STANDING_CLIENT: a standing seat needs both");
  for (const [name, value] of [["AWEB_STANDING_IDENTITY_HOME", identityHome], ["AWEB_STANDING_CLIENT", client]] as const) {
    if (!isAbsolute(value)) throw new Error(`${name} must be an absolute path`);
  }
  return { identityHome, client };
}

export interface StandingRelayOptions {
  seat: StandingSeat;
  /** Presents one awakening to Claude; resolves once the notification is sent. */
  notify: (awakening: ChannelAwakening) => Promise<void>;
  /** Aborted when the host shuts the plugin down. */
  signal: AbortSignal;
  log: (message: string) => void;
}

/** How long a stopped channel has to exit before it is killed. */
const STOP_GRACE_MS = 5_000;
/** The longest diagnostic taken from the channel's stderr. */
const DIAGNOSTIC_MAX = 300;

/**
 * Runs the seat's channel and relays it until the host shuts the plugin down,
 * when the channel is stopped and reaped and the promise resolves. Any other
 * end of the channel, a clean one included, rejects: the channel's owner
 * already reconnects, so an exit is a failure to report, not to retry.
 *
 * Either end is bounded: it waits for no notification, presents no queued
 * line and starts no ack, and an ack already running is killed and reaped. A
 * mail whose presentation the end interrupted stays unread.
 */
export function runStandingRelay(options: StandingRelayOptions): Promise<void> {
  const { seat, signal } = options;
  return new Promise<void>((resolve, reject) => {
    const child = spawn(seat.client, ["--identity-home", seat.identityHome, "channel", "stdio"], { stdio: ["pipe", "pipe", "pipe"] });
    const ended = new AbortController();
    let lastDiagnostic = "";
    let relayed: Promise<void> = Promise.resolve();
    const acks = new Set<Promise<void>>();

    // The channel's stderr is not forwarded: only its last line is kept, as
    // the diagnostic of an unexpected end.
    createInterface({ input: child.stderr }).on("line", (text) => {
      const line = sanitized(text);
      if (line) lastDiagnostic = line;
    });
    createInterface({ input: child.stdout }).on("line", (text) => {
      relayed = relayed.then(() => relayLine(text, options, ended.signal, acks));
    });

    const stop = () => {
      ended.abort();
      child.kill("SIGTERM");
      const kill = setTimeout(() => child.kill("SIGKILL"), STOP_GRACE_MS);
      child.once("close", () => clearTimeout(kill));
    };
    if (signal.aborted) stop();
    else signal.addEventListener("abort", stop, { once: true });

    child.once("error", (error) => {
      signal.removeEventListener("abort", stop);
      ended.abort();
      reject(new Error(`could not start the standing channel (${seat.client} channel stdio): ${error.message}`));
    });
    child.once("close", (code, exitSignal) => {
      signal.removeEventListener("abort", stop);
      ended.abort();
      void Promise.allSettled([...acks]).then(() => {
        if (signal.aborted) {
          resolve();
          return;
        }
        const how = exitSignal ? `signal ${exitSignal}` : `exit code ${code}`;
        reject(new Error(`the standing channel (${seat.client} channel stdio) ended unexpectedly: ${how}${lastDiagnostic ? `: ${lastDiagnostic}` : ""}`));
      });
    });
  });
}

async function relayLine(text: string, options: StandingRelayOptions, ended: AbortSignal, acks: Set<Promise<void>>): Promise<void> {
  const { seat, notify, log } = options;
  if (ended.aborted) return;
  const line = parseStdioLine(text);
  if (line.kind === "ignored") {
    log(`[aw-channel] ignored a line from the standing channel: ${line.reason}`);
    return;
  }
  if (line.kind === "stream_state") {
    handleClaudeStreamState(line.state, log);
    return;
  }
  const awakening = line.awakening;
  try {
    await notify(awakening);
  } catch (error) {
    // Not acknowledged: the mail stays unread in the inbox, where it can be
    // recovered. The channel's own delivery mark records only the pipe write.
    log(`[aw-channel] could not present ${awakening.kind} ${awakening.meta.message_id || awakening.meta.session_id || ""}: ${errorText(error)}`);
    return;
  }
  const id = acknowledgedMailID(awakening);
  // A notification that settles after the end is not acknowledged.
  if (!id || ended.aborted) return;
  const ack = runClient(seat, ["mail", "ack", "--", id], ended);
  acks.add(ack);
  try {
    await ack;
  } catch (error) {
    if (!ended.aborted) log(`[aw-channel] could not acknowledge mail ${id}: ${errorText(error)}`);
  } finally {
    acks.delete(ack);
  }
}

/**
 * The mail an awakening acknowledges once Claude took it: the channel loop's
 * own rule (channel-core channel.ts, dispatchMailEvent): a presented mail is
 * acknowledged, a notice that it could not be decrypted is not.
 */
function acknowledgedMailID(awakening: ChannelAwakening): string | null {
  if (awakening.kind !== "mail" || awakening.meta.decrypted === "false") return null;
  return awakening.meta.message_id || null;
}

/** How long one client command may run before it is killed. */
const CLIENT_TIMEOUT_MS = 30_000;

/**
 * Runs the pinned client once. The relay's end, or the timeout, kills it with
 * SIGKILL, and the promise settles only at its close: the process has exited
 * and been reaped. Its stderr is kept for the failure it reports.
 */
function runClient(seat: StandingSeat, args: string[], ended: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(seat.client, ["--identity-home", seat.identityHome, ...args], { stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => {
      if (stderr.length < 64 * 1024) stderr += chunk;
    });
    const kill = () => child.kill("SIGKILL");
    const timer = setTimeout(kill, CLIENT_TIMEOUT_MS);
    ended.addEventListener("abort", kill, { once: true });
    const settled = () => {
      clearTimeout(timer);
      ended.removeEventListener("abort", kill);
    };
    child.once("error", (error) => {
      // Not started: there is no process to reap.
      if (child.pid !== undefined) return;
      settled();
      reject(error);
    });
    child.once("close", (code, signal) => {
      settled();
      if (code === 0) {
        resolve();
        return;
      }
      const how = signal ? `signal ${signal}` : `exit code ${code}`;
      reject(new Error(`${how}${sanitized(stderr) ? `: ${sanitized(stderr)}` : ""}`));
    });
  });
}

/** One line of text with no control characters, cut to DIAGNOSTIC_MAX. */
function sanitized(text: string): string {
  const line = text.split("\n")
    .map((part) => part.replace(/\u001b\[[0-9;?]*[ -\/]*[@-~]/g, "").replace(/[\u0000-\u001f\u007f-\u009f]/g, "").trim())
    .filter(Boolean).pop() || "";
  return line.length > DIAGNOSTIC_MAX ? `${line.slice(0, DIAGNOSTIC_MAX)}…` : line;
}

function errorText(error: unknown): string {
  return sanitized(error instanceof Error ? error.message : String(error));
}

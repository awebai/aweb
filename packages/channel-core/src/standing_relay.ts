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
 * Either end is bounded: it waits for no notification and presents no queued
 * line.
 *
 * Nothing is marked read here: a sent notification does not say whether
 * Claude showed it. The plugin's hook does (channel-standing hooks/mark-read.mjs).
 */
export function runStandingRelay(options: StandingRelayOptions): Promise<void> {
  const { seat, signal } = options;
  return new Promise<void>((resolve, reject) => {
    const child = spawn(seat.client, ["--identity-home", seat.identityHome, "channel", "stdio"], { env: { ...process.env, AWEB_CHANNEL_CHAT_READ: "manual" }, stdio: ["pipe", "pipe", "pipe"] });
    const ended = new AbortController();
    let lastDiagnostic = "";
    let relayed: Promise<void> = Promise.resolve();

    // The channel's stderr is not forwarded: only its last line is kept, as
    // the diagnostic of an unexpected end.
    createInterface({ input: child.stderr }).on("line", (text) => {
      const line = sanitized(text);
      if (line) lastDiagnostic = line;
    });
    createInterface({ input: child.stdout }).on("line", (text) => {
      relayed = relayed.then(() => relayLine(text, options, ended.signal));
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
      if (signal.aborted) {
        resolve();
        return;
      }
      const how = exitSignal ? `signal ${exitSignal}` : `exit code ${code}`;
      reject(new Error(`the standing channel (${seat.client} channel stdio) ended unexpectedly: ${how}${lastDiagnostic ? `: ${lastDiagnostic}` : ""}`));
    });
  });
}

async function relayLine(text: string, options: StandingRelayOptions, ended: AbortSignal): Promise<void> {
  const { notify, log } = options;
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
    log(`[aw-channel] could not present ${awakening.kind} ${awakening.meta.message_id || awakening.meta.session_id || ""}: ${errorText(error)}`);
  }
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

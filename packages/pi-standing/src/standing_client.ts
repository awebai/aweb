import { spawn, type ChildProcess } from "node:child_process";
import { constants as fsConstants } from "node:fs";
import { access, stat } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { createInterface } from "node:readline";
import { quotedAbsolutePath, type ChannelAwakening } from "@awebai/channel-core";

/**
 * The seat's bound aweb executable, set by the seat's launch from its binding.
 * Pi runs exactly this file: never a PATH lookup, never the frozen aw.
 */
export const STANDING_CLIENT_ENV = "AWEB_STANDING_CLIENT";

/**
 * The seat, set by the same launch. Pi requires it and runs every client
 * command under it, so the client never falls back to a home of its own
 * choosing, such as one in the working directory.
 */
export const STANDING_HOME_ENV = "AWEB_STANDING_IDENTITY_HOME";

/** How long a command that was asked to stop may take before it is killed. */
const DEFAULT_GRACE_MS = 2_000;

export interface StandingClient {
  command: string;
  /** The executable as the agent is taught to run it: the exact path, shell-quoted. */
  taught: string;
  /** The launcher-selected seat every command of this client runs under. */
  identityHome: string;
}
export interface Problem {
  problem: string;
}

export interface ClientResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
}

export interface StandingStatus {
  teamID: string;
  alias: string;
}

export async function resolveStandingClient(env: NodeJS.ProcessEnv = process.env): Promise<StandingClient | Problem> {
  const command = env[STANDING_CLIENT_ENV] || "";
  if (!command) {
    return { problem: `${STANDING_CLIENT_ENV} is not set. The seat's launch names its bound aweb executable there.` };
  }
  if (!isAbsolute(command)) {
    return { problem: `${STANDING_CLIENT_ENV} must be an absolute path to the seat's bound aweb executable.` };
  }
  const taught = quotedAbsolutePath(command);
  if (!taught) {
    return { problem: `${STANDING_CLIENT_ENV} must be an absolute path without control characters.` };
  }
  const identityHome = env[STANDING_HOME_ENV] || "";
  if (!identityHome) {
    return { problem: `${STANDING_HOME_ENV} is not set. The seat's launch names the seat there.` };
  }
  if (!isAbsolute(identityHome) || !quotedAbsolutePath(identityHome)) {
    return { problem: `${STANDING_HOME_ENV} must be an absolute path to the seat, without control characters.` };
  }
  try {
    if (!(await stat(command)).isFile()) throw new Error("not a file");
    await access(command, fsConstants.X_OK);
  } catch {
    return { problem: `${STANDING_CLIENT_ENV} (${command}) is not an executable file.` };
  }
  return { command, taught, identityHome };
}

function clientEnv(client: StandingClient): NodeJS.ProcessEnv {
  return { ...process.env, [STANDING_HOME_ENV]: client.identityHome };
}

/** Ask a child to stop, and kill it if it is still running after the grace period. */
function terminate(child: ChildProcess, graceMs: number): void {
  if (child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  const kill = setTimeout(() => child.kill("SIGKILL"), graceMs);
  child.once("close", () => clearTimeout(kill));
}

export interface RunOptions {
  timeoutMs?: number;
  /** Cancels the command; it settles once the child has closed. */
  signal?: AbortSignal;
  graceMs?: number;
}

/**
 * Runs one client command under the client's seat. It settles only after the
 * child closed: a timeout or cancellation stops it with SIGTERM, then SIGKILL
 * after the grace period, and rejects once it is gone.
 */
export function runClient(client: StandingClient, args: string[], cwd: string, options: RunOptions = {}): Promise<ClientResult> {
  const { timeoutMs = 10_000, signal, graceMs = DEFAULT_GRACE_MS } = options;
  const command = `${client.taught} ${args.join(" ")}`;
  return new Promise((resolve, reject) => {
    const child = spawn(client.command, args, { cwd, env: clientEnv(client), stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let stopped: Error | undefined;
    let spawnError: Error | undefined;
    const stop = (reason: Error) => {
      if (stopped) return;
      stopped = reason;
      terminate(child, graceMs);
    };
    const timer = setTimeout(() => stop(new Error(`${command} timed out after ${timeoutMs}ms`)), timeoutMs);
    const onAbort = () => stop(new Error(`${command} was cancelled`));
    if (signal?.aborted) onAbort();
    else signal?.addEventListener("abort", onAbort, { once: true });
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.on("error", (error) => { spawnError = error; });
    child.on("close", (exitCode) => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      const failure = spawnError ?? stopped;
      if (failure) reject(failure);
      else resolve({ exitCode, stdout, stderr });
    });
  });
}

/** The seat's readiness: its client reaches the seat's service and names the team and alias it acts as. */
export async function readStandingStatus(client: StandingClient, cwd: string, signal?: AbortSignal): Promise<StandingStatus | Problem> {
  const args = ["workspace", "status", "--json"];
  const result = await runClient(client, args, cwd, { signal }).catch((error): ClientResult => ({
    exitCode: 1,
    stdout: "",
    stderr: error instanceof Error ? error.message : String(error),
  }));
  const command = `${client.taught} ${args.join(" ")}`;
  if (result.exitCode !== 0) {
    return { problem: `${command} failed:\n${(result.stderr || result.stdout).trim() || `exit ${result.exitCode}`}` };
  }
  try {
    const answer = JSON.parse(result.stdout) as { selected_team?: unknown; workspace?: { alias?: unknown } };
    if (typeof answer.selected_team === "string" && answer.selected_team
      && typeof answer.workspace?.alias === "string" && answer.workspace.alias) {
      return { teamID: answer.selected_team, alias: answer.workspace.alias };
    }
  } catch {
    // Reported below with the command that answered.
  }
  return { problem: `${command} did not name the selected team and this seat's alias.` };
}

const AWAKENING_KINDS = new Set(["mail", "chat", "room", "control", "app", "channel"]);
const DELIVERY_INTENTS = new Set(["wake", "steer", "ambient"]);

type StdioLine =
  | { awakening: ChannelAwakening }
  /** A typed record: never an awakening, whatever else it carries. */
  | { typed: unknown }
  | { invalid: true };

function parseStdioLine(line: string): StdioLine {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return { invalid: true };
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) return { invalid: true };
  const candidate = value as Record<string, unknown>;
  // The top-level type is checked first: a typed line is a record of the
  // stream, such as its state, and is never presented or acknowledged.
  if (Object.hasOwn(candidate, "type")) return { typed: candidate.type };
  const meta = candidate.meta;
  if (typeof candidate.kind !== "string" || !AWAKENING_KINDS.has(candidate.kind)) return { invalid: true };
  if (typeof candidate.deliveryIntent !== "string" || !DELIVERY_INTENTS.has(candidate.deliveryIntent)) return { invalid: true };
  if (typeof candidate.content !== "string") return { invalid: true };
  if (!meta || typeof meta !== "object" || Array.isArray(meta)) return { invalid: true };
  if (!Object.values(meta).every((entry) => typeof entry === "string")) return { invalid: true };
  return { awakening: value as ChannelAwakening };
}

/**
 * Mail Pi acknowledges once the session accepted its presentation, as the
 * channel loop did before stdio left acknowledgment to its integration:
 * every presented mail except one the channel could not decrypt.
 */
function acknowledgedMailID(awakening: ChannelAwakening): string | undefined {
  if (awakening.kind !== "mail" || awakening.meta.decrypted === "false") return undefined;
  return awakening.meta.message_id || undefined;
}

export interface StandingChannelOptions {
  client: StandingClient;
  cwd: string;
  signal: AbortSignal;
  /** Resolves once Pi accepted the awakening into the session. */
  present(awakening: ChannelAwakening): Promise<void>;
  /** An operator-facing problem with the channel; never model input. */
  report(message: string): void;
  /** One line of the client's own diagnostics. */
  log(line: string): void;
  graceMs?: number;
}

/**
 * Runs the seat's `channel stdio` until the signal aborts it. The client
 * selects the seat, verifies its service binding, keeps its stores outside
 * the seat and writes one awakening per stdout line.
 *
 * It settles only once the channel and every acknowledgment it started have
 * closed: when either ends, no new acknowledgment starts and running ones
 * are cancelled. An abort ends the channel's input, then stops it with
 * SIGTERM and SIGKILL if it outlives the grace periods; it then resolves. A
 * channel that stops on its own rejects.
 */
export function runStandingChannel(options: StandingChannelOptions): Promise<void> {
  const { client, cwd, signal, graceMs = DEFAULT_GRACE_MS } = options;
  return new Promise((resolve, reject) => {
    const child = spawn(client.command, ["channel", "stdio"], { cwd, env: clientEnv(client), stdio: ["pipe", "pipe", "pipe"] });
    const acknowledgments = new AbortController();
    const running = new Set<Promise<void>>();
    let ended = false;
    let spawnError: Error | undefined;
    let escalation: ReturnType<typeof setTimeout> | undefined;
    // The client stops when its stdin ends.
    const stop = () => {
      child.stdin.end();
      escalation = setTimeout(() => terminate(child, graceMs), graceMs);
    };
    if (signal.aborted) stop();
    else signal.addEventListener("abort", stop, { once: true });
    child.stdin.on("error", () => {});

    const acknowledge = (id: string) => {
      const ack = runClient(client, ["mail", "ack", id], cwd, { signal: acknowledgments.signal, graceMs }).then(
        (result) => {
          if (result.exitCode !== 0) {
            options.report(`aweb mail ack ${id} failed: ${(result.stderr || result.stdout).trim() || `exit ${result.exitCode}`}`);
          }
        },
        (error) => {
          if (acknowledgments.signal.aborted) return;
          options.report(`aweb mail ack ${id} failed: ${error instanceof Error ? error.message : String(error)}`);
        },
      );
      running.add(ack);
      void ack.finally(() => running.delete(ack));
    };

    createInterface({ input: child.stderr }).on("line", (line) => options.log(line));
    createInterface({ input: child.stdout }).on("line", (line) => {
      if (ended || signal.aborted) return;
      const parsed = parseStdioLine(line);
      if ("typed" in parsed) {
        options.log(`aweb channel record not presented (type ${JSON.stringify(parsed.typed)})`);
        return;
      }
      if ("invalid" in parsed) {
        options.report(`aweb channel sent a line that is not an awakening: ${line.slice(0, 200)}`);
        return;
      }
      const { awakening } = parsed;
      const id = acknowledgedMailID(awakening);
      options.present(awakening).then(() => {
        if (id && !ended && !signal.aborted) acknowledge(id);
      }).catch((error) => {
        if (ended || signal.aborted) return;
        options.report(`aweb ${awakening.kind} ${awakening.meta.message_id || ""} was not delivered: ${error instanceof Error ? error.message : String(error)}`);
      });
    });

    child.on("error", (error) => { spawnError = error; });
    child.on("close", (code, killedBy) => {
      ended = true;
      clearTimeout(escalation);
      signal.removeEventListener("abort", stop);
      acknowledgments.abort();
      void Promise.allSettled([...running]).then(() => {
        if (spawnError) reject(spawnError);
        else if (signal.aborted) resolve();
        else reject(new Error(`${client.taught} channel stdio exited (${killedBy ?? `exit ${code}`})`));
      });
    });
  });
}

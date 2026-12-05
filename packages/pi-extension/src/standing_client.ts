import { spawn } from "node:child_process";
import { constants as fsConstants } from "node:fs";
import { access, stat } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { createInterface } from "node:readline";
import { quotedAbsolutePath, type ChannelAwakening } from "@awebai/channel-core";

/**
 * The seat's bound aweb executable, set by the seat's launch from its binding.
 * Pi runs exactly this file: never a PATH lookup, never the frozen aw. The
 * seat itself is selected by AWEB_STANDING_IDENTITY_HOME, which the client
 * resolves.
 */
export const STANDING_CLIENT_ENV = "AWEB_STANDING_CLIENT";

export interface StandingClient {
  command: string;
  /** The executable as the agent is taught to run it: the exact path, shell-quoted. */
  taught: string;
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
  try {
    if (!(await stat(command)).isFile()) throw new Error("not a file");
    await access(command, fsConstants.X_OK);
  } catch {
    return { problem: `${STANDING_CLIENT_ENV} (${command}) is not an executable file.` };
  }
  return { command, taught };
}

export function runClient(client: StandingClient, args: string[], cwd: string, timeoutMs = 10_000): Promise<ClientResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(client.command, args, { cwd, env: process.env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGTERM");
      reject(new Error(`${client.taught} ${args.join(" ")} timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.on("close", (exitCode) => {
      clearTimeout(timer);
      resolve({ exitCode, stdout, stderr });
    });
  });
}

/** The seat's readiness: its client reaches the seat's service and names the team and alias it acts as. */
export async function readStandingStatus(client: StandingClient, cwd: string): Promise<StandingStatus | Problem> {
  const args = ["workspace", "status", "--json"];
  const result = await runClient(client, args, cwd).catch((error): ClientResult => ({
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

function parseAwakening(line: string): ChannelAwakening | undefined {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return undefined;
  }
  if (!value || typeof value !== "object") return undefined;
  const candidate = value as Record<string, unknown>;
  const meta = candidate.meta;
  if (typeof candidate.kind !== "string" || !AWAKENING_KINDS.has(candidate.kind)) return undefined;
  if (typeof candidate.deliveryIntent !== "string" || !DELIVERY_INTENTS.has(candidate.deliveryIntent)) return undefined;
  if (typeof candidate.content !== "string") return undefined;
  if (!meta || typeof meta !== "object" || Array.isArray(meta)) return undefined;
  if (!Object.values(meta).every((entry) => typeof entry === "string")) return undefined;
  return value as ChannelAwakening;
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
}

/**
 * Runs the seat's `channel stdio` until the signal aborts it. The client
 * selects the seat, verifies its service binding, keeps its stores outside
 * the seat and writes one awakening per stdout line. Resolves when an abort
 * ends it; rejects when the client stops on its own.
 */
export function runStandingChannel(options: StandingChannelOptions): Promise<void> {
  const { client, cwd, signal } = options;
  return new Promise((resolve, reject) => {
    const child = spawn(client.command, ["channel", "stdio"], { cwd, env: process.env, stdio: ["pipe", "pipe", "pipe"] });
    // The client stops when its stdin ends.
    const stop = () => child.stdin.end();
    if (signal.aborted) stop();
    else signal.addEventListener("abort", stop, { once: true });
    child.stdin.on("error", () => {});

    createInterface({ input: child.stderr }).on("line", (line) => options.log(line));
    createInterface({ input: child.stdout }).on("line", (line) => {
      const awakening = parseAwakening(line);
      if (!awakening) {
        options.report(`aweb channel sent a line that is not an awakening: ${line.slice(0, 200)}`);
        return;
      }
      const id = acknowledgedMailID(awakening);
      options.present(awakening).then(async () => {
        if (!id || signal.aborted) return;
        const result = await runClient(client, ["mail", "ack", id], cwd);
        if (result.exitCode !== 0) {
          options.report(`aweb mail ack ${id} failed: ${(result.stderr || result.stdout).trim() || `exit ${result.exitCode}`}`);
        }
      }).catch((error) => {
        if (signal.aborted) return;
        options.report(`aweb ${awakening.kind} ${awakening.meta.message_id || ""} was not delivered: ${error instanceof Error ? error.message : String(error)}`);
      });
    });

    child.on("error", (error) => {
      signal.removeEventListener("abort", stop);
      reject(error);
    });
    child.on("close", (code, killedBy) => {
      signal.removeEventListener("abort", stop);
      if (signal.aborted) resolve();
      else reject(new Error(`${client.taught} channel stdio exited (${killedBy ?? `exit ${code}`})`));
    });
  });
}

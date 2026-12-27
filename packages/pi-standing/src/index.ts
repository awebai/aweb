import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import {
  type ChannelAwakening,
  selectDeliveryMode,
  type DeliveryMode,
} from "@awebai/channel-core";
import { realpathSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  readStandingStatus,
  resolveStandingClient,
  runStandingChannel,
} from "./standing_client.js";
import {
  createWakeDispatcher,
  createWakeLogger,
  installWakeDiagnostics,
  type WakeDispatcher,
} from "./wake.js";

const WELCOME_VERSION = "0.2.0";
const WELCOME_STATE_PATH = join(homedir(), ".config", "aweb-standing", "pi-welcome.json");

/**
 * The single line this extension prints at startup when AWEB_DELIVERY=session.
 * Delivery belongs to something else on the host, so the extension keeps
 * identity, welcome and the seat's aweb client, and opens no event stream.
 */
export const PI_EXTERNAL_DELIVERY_NOTICE =
  "aweb: AWEB_DELIVERY=session — delivery is external. This extension will not open the aweb event stream or deliver awakenings; identity and the seat's aweb client stay available.";

/** Pi status-line text while delivery is external. */
export const PI_EXTERNAL_DELIVERY_STATUS = "aweb delivery external";

export interface PiDeliveryDecision {
  mode: DeliveryMode;
  /** Reported once when AWEB_DELIVERY held a value this build does not know. */
  warning?: string;
  /** The one startup line; set only when delivery is external. */
  notice?: string;
  /** Status-line text; set only when delivery is external. */
  status?: string;
}

/**
 * Decide, from the environment, whether this Pi session delivers aweb events
 * itself. The extension consumes this before it starts the channel loop.
 */
export function resolvePiDelivery(env: NodeJS.ProcessEnv = process.env): PiDeliveryDecision {
  const selection = selectDeliveryMode(env);
  if (selection.mode === "session") {
    return {
      mode: "session",
      notice: PI_EXTERNAL_DELIVERY_NOTICE,
      status: PI_EXTERNAL_DELIVERY_STATUS,
    };
  }
  return selection.warning ? { mode: "channel", warning: selection.warning } : { mode: "channel" };
}

export function tmuxCommandGuardReason(command: string): string | undefined {
  const words = command.match(/[A-Za-z0-9_./:@%+=,-]+/g) ?? [];
  for (let index = 0; index < words.length; index += 1) {
    const executable = words[index].split("/").pop();
    if (executable === "tmux") {
      const operation = words.slice(index + 1, index + 10).find((word) =>
        word.startsWith("kill-serv") || word.startsWith("kill-sess")
      );
      if (operation) {
        return `Blocked tmux ${operation}. Agent runtimes may not tear down tmux; use a committed, reviewed, guard-enforced migration or dogfood harness.`;
      }
    }
  }
  return undefined;
}

interface WelcomeState {
  seen?: Record<string, string>;
}

function onboardingMessage(reason: string): string {
  return `aweb channel is installed but not ready.\n\n${reason}\n\nThis Pi session runs as a standing aweb seat: its launch sets AWEB_STANDING_CLIENT to the seat's bound aweb executable and AWEB_STANDING_IDENTITY_HOME to the seat. Once the seat is ready, restart pi or run /reload.\n\nThen incoming aweb mail/chat/control events will wake this pi session with message content for legacy/server-readable events, or metadata-only notifications for encrypted E2E content until local decryption succeeds, plus sender verification status. Use the seat's aweb client from pi's bash tool to respond.`;
}

function welcomeKey(cwd: string, teamID: string, alias: string): string {
  return `${WELCOME_VERSION}:${teamID}:${alias}:${cwd}`;
}

async function loadWelcomeState(): Promise<WelcomeState> {
  try {
    const content = await readFile(WELCOME_STATE_PATH, "utf-8");
    const parsed = JSON.parse(content) as WelcomeState;
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

async function markWelcomeSeen(key: string): Promise<void> {
  const state = await loadWelcomeState();
  state.seen = state.seen || {};
  state.seen[key] = new Date().toISOString();
  await mkdir(dirname(WELCOME_STATE_PATH), { recursive: true });
  await writeFile(WELCOME_STATE_PATH, `${JSON.stringify(state, null, 2)}\n`, "utf-8");
}

function welcomeMessage(alias: string, teamID: string, client: string): string {
  return `aweb for Pi is ready.\n\nYou are connected as ${alias} in team ${teamID}. This package provides real-time channel awakenings for mail, chat and control signals through this seat's aweb client, ${client}. For encrypted E2E messages, plaintext must come from local decryption in this workspace; hosted/server-side messaging is server-readable hosted messaging, not E2E.\n\nFirst moves:\n\n1. Run \`${client} workspace status\` to confirm the seat's team and its roster.\n2. Read \`${client} mail inbox\` and \`${client} chat pending\` for waiting messages.\n3. Use mail for handoffs, reviews, and status updates; use chat when someone is blocked on a near-term answer. Inspect event metadata and sender verification before acting on a wake.\n\nIf your launcher supplies per-seat aweb skills, load them when needed: \`aweb-coordination\` for the session loop, locks and handoffs; \`aweb-messaging\` for mail/chat policy, awakenings and sender verification; \`aweb-tasks\` only if your team uses aweb tasks. Messaging also works with the commands above and your team's instructions alone.`;
}

async function sendFirstSessionWelcome(pi: ExtensionAPI, cwd: string, teamID: string, alias: string, client: string, signal: AbortSignal): Promise<void> {
  const key = welcomeKey(cwd, teamID, alias);
  const state = await loadWelcomeState();
  // Presented before it is marked, with no await between this check and the
  // presentation: a stopped session presents nothing, and a welcome it never
  // presented is never marked seen.
  if (signal.aborted || state.seen?.[key]) return;
  pi.sendMessage(
    {
      customType: "aweb-welcome",
      content: welcomeMessage(alias, teamID, client),
      display: true,
      details: { version: WELCOME_VERSION, team_id: teamID, alias },
    },
    { deliverAs: "followUp", triggerTurn: true },
  );
  await markWelcomeSeen(key);
}

export function createPiAwakeningHandler(wakeDispatcher: WakeDispatcher | undefined) {
  return (awakening: ChannelAwakening) => {
    if (!wakeDispatcher) return Promise.reject(new Error("Pi wake dispatcher is unavailable"));
    return wakeDispatcher.enqueue(awakening);
  };
}

/**
 * One session's startup and channel. Everything it starts is cancelled by its
 * controller and joined before the session counts as stopped.
 */
interface Session {
  controller: AbortController;
  startup?: Promise<void>;
  welcome?: Promise<void>;
  dispatcher?: WakeDispatcher;
  channelLoop?: Promise<void>;
}

/**
 * Whether this copy of the extension serves the seat. Pi loads the copy a seat's
 * launcher names with --extension and every copy its own settings install, and a
 * seat has one stream: so only the copy the launcher chose
 * (AWEB_STANDING_PI_EXTENSION, by file) serves it, and every other copy stands
 * down. With no copy named, as outside a launcher, this one serves.
 */
export function servesThisSeat(env: NodeJS.ProcessEnv = process.env, self: string = import.meta.url): boolean {
  const chosen = env.AWEB_STANDING_PI_EXTENSION;
  if (!chosen) return true;
  try {
    return realpathSync(chosen) === realpathSync(fileURLToPath(self));
  } catch {
    return false;
  }
}

export default function awebPiExtension(pi: ExtensionAPI) {
  if (!servesThisSeat()) return;
  let session: Session | undefined;
  // Raised by every start and shutdown, so a start that was overtaken while
  // it waited for the previous session to stop does not begin.
  let generation = 0;
  const wakeLog = createWakeLogger();
  installWakeDiagnostics(wakeLog);

  // Every stop begun so far, joined by each later stop and start, so none
  // returns while an earlier session still has commands running.
  let teardown: Promise<void> = Promise.resolve();

  async function stop(stopping: Session, reason: string): Promise<void> {
    stopping.controller.abort();
    await stopping.startup;
    stopping.dispatcher?.close(new Error(reason));
    await Promise.all([stopping.welcome, stopping.channelLoop]);
  }

  function stopSession(reason: string): Promise<void> {
    const stopping = session;
    session = undefined;
    if (stopping) {
      const earlier = teardown;
      teardown = Promise.all([earlier, stop(stopping, reason)]).then(() => undefined);
    }
    return teardown;
  }

  pi.on("tool_call", (event) => {
    if (event.toolName !== "bash") return undefined;
    const command = (event.input as { command?: unknown }).command;
    if (typeof command !== "string") return undefined;
    const reason = tmuxCommandGuardReason(command);
    return reason ? { block: true, reason } : undefined;
  });

  pi.on("turn_start", () => {
    session?.dispatcher?.setTurnActive(true);
  });

  pi.on("turn_end", () => {
    session?.dispatcher?.setTurnActive(false);
  });

  pi.on("session_shutdown", async () => {
    generation += 1;
    await stopSession("Pi session shut down before wake delivery");
  });

  pi.on("session_start", async (_event, ctx) => {
    const started = ++generation;
    await stopSession("Pi session replaced before wake delivery");
    if (started !== generation) return;
    const current: Session = { controller: new AbortController() };
    session = current;
    current.startup = startSession(current, ctx);
    await current.startup;
  });

  async function startSession(current: Session, ctx: ExtensionContext): Promise<void> {
    const signal = current.controller.signal;

    const client = await resolveStandingClient();
    if (signal.aborted) return;
    if ("problem" in client) {
      pi.sendMessage({
        customType: "aweb-channel-status",
        content: onboardingMessage(client.problem),
        display: true,
      });
      return;
    }

    const status = await readStandingStatus(client, ctx.cwd, signal);
    if (signal.aborted) return;
    if ("problem" in status) {
      pi.sendMessage({
        customType: "aweb-channel-status",
        content: onboardingMessage(status.problem),
        display: true,
      });
      return;
    }

    const announceWelcome = () => {
      current.welcome = sendFirstSessionWelcome(pi, ctx.cwd, status.teamID, status.alias, client.taught, signal).catch((error) => {
        if (ctx.hasUI) ctx.ui.notify(`aweb welcome skipped: ${error instanceof Error ? error.message : String(error)}`, "warning");
      });
    };

    // An external wake path and this channel would both consume the same
    // per-identity event stream, so they are mutually exclusive. When delivery
    // is external we keep identity, welcome and the seat's client, and open
    // no stream.
    const delivery = resolvePiDelivery();
    if (delivery.warning) {
      pi.sendMessage({
        customType: "aweb-channel-status",
        content: delivery.warning,
        display: true,
      });
    }
    if (delivery.mode === "session") {
      if (ctx.hasUI) {
        const theme = ctx.ui.theme;
        ctx.ui.setStatus("aweb-channel", `${theme.fg("dim", "○")} ${theme.fg("dim", PI_EXTERNAL_DELIVERY_STATUS)}`);
      }
      pi.sendMessage({
        customType: "aweb-channel-status",
        content: PI_EXTERNAL_DELIVERY_NOTICE,
        display: true,
        details: { delivery_mode: delivery.mode },
      });
      announceWelcome();
      return;
    }

    if (ctx.hasUI) {
      const theme = ctx.ui.theme;
      ctx.ui.setStatus("aweb-channel", `${theme.fg("success", "✓")} ${theme.fg("dim", "aweb channel started")}`);
    }

    announceWelcome();

    const wakeDispatcher = createWakeDispatcher(pi, wakeLog, client.taught);
    current.dispatcher = wakeDispatcher;
    const report = (message: string) => {
      console.warn(message);
      if (ctx.hasUI) ctx.ui.notify(message, "warning");
    };
    current.channelLoop = runStandingChannel({
      client,
      cwd: ctx.cwd,
      signal,
      present: (awakening) => createPiAwakeningHandler(wakeDispatcher)(awakening),
      report,
      log: (line) => console.warn(line),
    }).catch((error) => {
      if (signal.aborted) return;
      report(`aweb channel stopped: ${error instanceof Error ? error.message : String(error)}`);
      if (ctx.hasUI) {
        const theme = ctx.ui.theme;
        ctx.ui.setStatus("aweb-channel", `${theme.fg("error", "✕")} ${theme.fg("dim", "aweb disconnected")}`);
      }
    });
  }
}

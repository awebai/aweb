import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import {
  ackMessage,
  type ActivityEmitter,
  createActivityEmitter,
  endActivity,
  createChannelClient,
  createChannelCredentialReload,
  createRegistryResolver,
  type ChannelAwakening,
  formatEventStreamState,
  localClockTime,
  loadSessionPinStore,
  type RegistryIdentityConfig,
  type ResolveTxt,
  resolveConfig,
  ReceiveStreamReceipt,
  selectDeliveryMode,
  type DeliveryMode,
  type EventStreamState,
  SenderTrustManager,
  startChannelLoop,
  startPresenceHeartbeat,
} from "@awebai/channel-core";
import { access, mkdir, readFile, writeFile } from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import { homedir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { createRequire } from "node:module";
import { spawn } from "node:child_process";
import {
  createWakeDispatcher,
  createWakeLogger,
  installWakeDiagnostics,
  type WakeDispatcher,
} from "./wake.js";
import { registerActivityHandlers } from "./activity.js";

interface AwResolution {
  command: string;
  source: "path" | "bundled";
}

interface AwCommandResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
}

const require = createRequire(import.meta.url);
const WELCOME_VERSION = "0.1.0";
const WELCOME_STATE_PATH = join(homedir(), ".config", "aw", "pi-welcome.json");

export function loadChannelConfig(workdir: string) {
  return resolveConfig(workdir);
}

export function createPiRegistryResolver(
  config: RegistryIdentityConfig,
  resolveTxt?: ResolveTxt,
) {
  return createRegistryResolver(config, resolveTxt);
}

/**
 * The single line this extension prints at startup when AWEB_DELIVERY=session.
 * Delivery belongs to something else on the host, so the extension keeps
 * identity, welcome and the aw CLI, and opens no event stream.
 */
export const PI_EXTERNAL_DELIVERY_NOTICE =
  "aweb: AWEB_DELIVERY=session — delivery is external. This extension will not open the aweb event stream or deliver awakenings; identity and the aw CLI stay available.";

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
    if (executable === "aw") {
      const tail = words.slice(index + 1, index + 12);
      if (tail.includes("team") && tail.includes("up") && tail.includes("--recreate")) {
        return "Blocked aw team admin up --recreate. Agent runtimes may not tear down tmux; use a committed, reviewed, guard-enforced harness.";
      }
    }
  }
  return undefined;
}

interface WelcomeState {
  seen?: Record<string, string>;
}

async function isExecutable(path: string): Promise<boolean> {
  try {
    await access(path, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

async function findOnPath(name: string): Promise<string | undefined> {
  const paths = (process.env.PATH || "").split(delimiter).filter(Boolean);
  for (const dir of paths) {
    const candidate = join(dir, name);
    if (await isExecutable(candidate)) return candidate;
  }
  return undefined;
}

async function resolveBundledAw(): Promise<string | undefined> {
  try {
    const packageJSONPath = require.resolve("@awebai/aw/package.json");
    const packageRoot = dirname(packageJSONPath);
    const packageJSON = require(packageJSONPath) as { bin?: string | Record<string, string> };
    const bin = typeof packageJSON.bin === "string" ? packageJSON.bin : packageJSON.bin?.aw;
    if (!bin) return undefined;
    const candidate = join(packageRoot, bin);
    return (await isExecutable(candidate)) ? candidate : undefined;
  } catch {
    return undefined;
  }
}

async function resolveAw(): Promise<AwResolution | undefined> {
  const pathAw = await findOnPath(process.platform === "win32" ? "aw.cmd" : "aw");
  if (pathAw) return { command: pathAw, source: "path" };

  const bundledAw = await resolveBundledAw();
  if (bundledAw) return { command: bundledAw, source: "bundled" };

  return undefined;
}

function runAw(aw: AwResolution, args: string[], cwd: string, timeoutMs = 10_000): Promise<AwCommandResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(aw.command, args, {
      cwd,
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGTERM");
      reject(new Error(`aw ${args.join(" ")} timed out after ${timeoutMs}ms`));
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

function onboardingMessage(reason: string): string {
  return `aweb channel is installed but not ready.\n\n${reason}\n\nTo enable aweb awakenings in pi:\n\n1. Initialize this worktree for aweb:\n\n   aw init\n\n2. Then restart pi or run /reload.\n\nOnce initialized, incoming aweb mail/chat/control events will wake this pi session with message content for legacy/server-readable events, or metadata-only notifications for encrypted E2E content until local decryption succeeds, plus sender verification status. Use the aw CLI from pi's bash tool to respond.`;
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

function welcomeMessage(alias: string, teamID: string): string {
  return `aweb for Pi is ready.\n\nYou are connected as ${alias} in team ${teamID}. This package provides real-time channel awakenings for mail, chat and control signals, and the aw CLI. For encrypted E2E messages, plaintext must come from local decryption in this workspace; hosted/server-side messaging is server-readable hosted messaging, not E2E.\n\nFirst moves:\n\n1. Run \`aw workspace status\` to confirm identity, active team, locks, and presence.\n2. Read \`aw mail inbox\` and \`aw chat pending\` for waiting messages.\n3. Read \`aw instructions show\` for the team's operating rules and tracker.\n4. Use mail for handoffs, reviews, and status updates; use chat when someone is blocked on a near-term answer. Inspect event metadata and sender verification before acting on a wake.\n\nSkills are installed separately. For a standalone Pi agent, run this in that agent's folder to add CLI guidance to project settings: \`pi install -l npm:@awebai/claude-skills@latest\`, then \`/reload\` or restart Pi. Despite its package name, it supports Pi. If your orchestrator (such as OATS) already supplies per-home aweb skills, use those. Do not install this skills package user-wide on a host running OATS Pi homes: user-wide skills load in every Pi folder on that host. Messaging also works with the commands above and your team's instructions alone.\n\nSkills to load when installed and needed:\n\n- \`aweb-coordination\`: session loop, locks, handoffs, roles, and shared state.\n- \`aweb-tasks\`: if your team uses aweb tasks (it has tasks, or its instructions say so). Otherwise use the team's own tracker. Creating the first task is the opt-in.\n- \`aweb-messaging\`: mail/chat policy, awakenings, and sender verification.\n- \`aweb-team-membership\`: joining teams, certificates, authority, and contacts.\n\nFor a full walkthrough, see https://aweb.ai/docs/cli-tutorial/.`;
}

async function sendFirstSessionWelcome(pi: ExtensionAPI, cwd: string, teamID: string, alias: string): Promise<void> {
  const key = welcomeKey(cwd, teamID, alias);
  const state = await loadWelcomeState();
  if (state.seen?.[key]) return;
  await markWelcomeSeen(key);
  pi.sendMessage(
    {
      customType: "aweb-welcome",
      content: welcomeMessage(alias, teamID),
      display: true,
      details: { version: WELCOME_VERSION, team_id: teamID, alias },
    },
    { deliverAs: "followUp", triggerTurn: true },
  );
}

interface PiStreamStateContext {
  hasUI?: boolean;
  ui?: {
    theme: { fg(kind: string, text: string): string };
    setStatus(key: string, value: string): void;
  };
}

export function handlePiStreamState(
  state: EventStreamState,
  ctx: PiStreamStateContext,
  log: (message: string) => void = console.warn,
): void {
  if (ctx.hasUI && ctx.ui) {
    const theme = ctx.ui.theme;
    if (state.state === "disconnected") {
      ctx.ui.setStatus("aweb-channel", `${theme.fg("error", "✕")} ${theme.fg("dim", "aweb events down; retrying")}`);
    } else if (state.state === "refused") {
      const nextTry = localClockTime(state.nextAttemptAt ?? Date.now());
      ctx.ui.setStatus("aweb-channel", `${theme.fg("error", "✕")} ${theme.fg("dim", `aweb events refused (${state.cause}); next try ${nextTry}`)}`);
    } else {
      ctx.ui.setStatus("aweb-channel", `${theme.fg("success", "✓")} ${theme.fg("dim", "aweb connected")}`);
    }
  }
  if (state.state === "connected") return;
  log(formatEventStreamState(state));
}

// Marks a mail read once Pi has it in the session. A mail that never gets
// there (the session ended first) stays unread, where `aw mail inbox` shows it.
export function acknowledgePresentedMail(
  client: Parameters<typeof ackMessage>[0],
  awakening: ChannelAwakening,
  warn: (message: string) => void = console.warn,
): Promise<void> {
  const id = awakening.meta.message_id;
  if (awakening.kind !== "mail" || !id) return Promise.resolve();
  return ackMessage(client, id).catch((error) => {
    const detail = error instanceof Error ? error.message : String(error);
    warn(`aweb: could not mark mail ${JSON.stringify(id)} read: ${detail}`);
  });
}

export function createPiAwakeningHandler(wakeDispatcher: WakeDispatcher | undefined) {
  return (awakening: ChannelAwakening) => {
    if (!wakeDispatcher) return Promise.reject(new Error("Pi wake dispatcher is unavailable"));
    return wakeDispatcher.enqueue(awakening);
  };
}

export default function awebPiExtension(pi: ExtensionAPI) {
  let abortController: AbortController | undefined;
  let activity: ActivityEmitter | undefined;
  registerActivityHandlers(pi, () => activity);
  let channelLoop: Promise<void> | undefined;
  let wakeDispatcher: WakeDispatcher | undefined;
  // Wakes a closed dispatcher still held. Their mail is unread on the server
  // but already marked dispatched, so the stream will not present it again:
  // the next session of this process takes them over.
  let carriedWakes: ChannelAwakening[] = [];
  const closeWakeDispatcher = (reason: string) => {
    if (wakeDispatcher) carriedWakes.push(...wakeDispatcher.close(new Error(reason)));
    wakeDispatcher = undefined;
  };
  const wakeLog = createWakeLogger();
  installWakeDiagnostics(wakeLog);

  pi.on("tool_call", (event) => {
    if (event.toolName !== "bash") return undefined;
    const command = (event.input as { command?: unknown }).command;
    if (typeof command !== "string") return undefined;
    const reason = tmuxCommandGuardReason(command);
    return reason ? { block: true, reason } : undefined;
  });

  // Busy is Pi's own ctx.isIdle(), read when a wake is dispatched. These
  // events only tell the dispatcher when to look again. agent_settled is the
  // final idle signal (agent_end is not: a retry, a compaction or a queued
  // message may follow); the installed Pi types may predate it.
  pi.on("agent_start", () => {
    wakeDispatcher?.runStarted();
  });
  (pi.on as unknown as (event: string, handler: () => void) => void)("agent_settled", () => {
    wakeDispatcher?.flushHeld();
  });
  pi.on("session_compact", () => {
    wakeDispatcher?.flushHeld();
  });
  pi.on("message_end", (event) => {
    wakeDispatcher?.messageEntered(event.message);
    return undefined;
  });

  pi.on("session_shutdown", async () => {
    const ending = activity;
    activity = undefined;
    await endActivity(ending);
    abortController?.abort();
    abortController = undefined;
    closeWakeDispatcher("Pi session shut down before wake delivery");
    await channelLoop;
  });

  pi.on("session_start", async (_event, ctx) => {
    const replaced = activity;
    activity = undefined;
    await endActivity(replaced);
    abortController?.abort();
    closeWakeDispatcher("Pi session replaced before wake delivery");
    await channelLoop;
    abortController = new AbortController();

    const aw = await resolveAw();
    if (!aw) {
      pi.sendMessage({
        customType: "aweb-channel-status",
        content: onboardingMessage("The aw CLI could not be found on PATH and the bundled @awebai/aw dependency could not be resolved."),
        display: true,
      });
      return;
    }

    const status = await runAw(aw, ["workspace", "status"], ctx.cwd).catch((error) => ({
      exitCode: 1,
      stdout: "",
      stderr: error instanceof Error ? error.message : String(error),
    }));

    if (status.exitCode !== 0) {
      pi.sendMessage({
        customType: "aweb-channel-status",
        content: onboardingMessage(`aw is available (${aw.source}) but this directory is not ready.\n\naw workspace status failed:\n${(status.stderr || status.stdout).trim() || "unknown error"}`),
        display: true,
      });
      return;
    }

    let config;
    let client;
    try {
      config = await loadChannelConfig(ctx.cwd);
      client = createChannelClient(config);
      startPresenceHeartbeat(client, abortController.signal, (message) => console.warn(message));
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      pi.sendMessage({
        customType: "aweb-channel-status",
        content: onboardingMessage(`aw is available (${aw.source}) but aweb channel configuration could not be loaded.\n\n${message}`),
        display: true,
      });
      return;
    }

    // Activity publishes whichever way chat is delivered; it is attributed only
    // when this extension presents the chat wake itself.
    try {
      activity = createActivityEmitter(config, client, { workRoot: ctx.cwd, log: (line) => console.warn(line) });
    } catch (error) {
      console.warn(`aweb activity is off for this session: ${error instanceof Error ? error.message : String(error)}`);
    }

    const announceWelcome = () => {
      void sendFirstSessionWelcome(pi, ctx.cwd, config.teamID, config.alias).catch((error) => {
        if (ctx.hasUI) ctx.ui.notify(`aweb welcome skipped: ${error instanceof Error ? error.message : String(error)}`, "warning");
      });
    };

    // An external wake path and this channel would both consume the same
    // per-identity event stream, so they are mutually exclusive. When delivery
    // is external we keep identity, welcome and the aw CLI, and open no
    // stream.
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

    // Fail closed: never start the channel with a discarded (empty) trust store.
    const pinStore = await loadSessionPinStore((message) => {
      pi.sendMessage({
        customType: "aweb-channel-status",
        content: onboardingMessage(`aweb channel did not start: the trust pin store is unreadable or corrupt.\n\n${message}`),
        display: true,
      });
    });
    if (!pinStore) return;
    const registry = createPiRegistryResolver(config);
    const trust = new SenderTrustManager(
      client,
      registry,
      config.teamID,
      config.did,
      config.stableID,
    );

    if (ctx.hasUI) {
      const theme = ctx.ui.theme;
      ctx.ui.setStatus("aweb-channel", `${theme.fg("warning", "…")} ${theme.fg("dim", "aweb connecting")}`);
    }

    announceWelcome();

    const signal = abortController.signal;
    const receipt = new ReceiveStreamReceipt({
      identityHome: config.identityHome!, kind: "pi-extension", did: config.did, stableID: config.stableID,
      onError: (message) => console.warn(message),
    });
    wakeDispatcher = createWakeDispatcher(pi, wakeLog, {
      isBusy: () => !ctx.isIdle(),
      onPresented: (awakening) => acknowledgePresentedMail(client, awakening),
    });
    for (const awakening of carriedWakes.splice(0)) {
      wakeDispatcher.enqueue(awakening).catch(() => {});
    }
    const self = {
      alias: config.alias,
      address: config.address,
      did: config.did,
      stableID: config.stableID,
    };
    channelLoop = startChannelLoop({
      client,
      pinStore,
      trust,
      self,
      signal,
      teamID: config.teamID,
      workdir: ctx.cwd,
      onAwakening: (awakening) => createPiAwakeningHandler(wakeDispatcher)(awakening),
      // The dispatcher accepts a wake before Pi shows it (it holds mail while
      // Pi is busy), so acceptance is not presentation. Mail is acknowledged
      // by acknowledgePresentedMail once its message is in the session.
      mailAcknowledgment: "manual",
      onChatPresented: (sessionID, options) => activity?.chatWakeDelivered(sessionID, options),
      onStreamState: (state) => handlePiStreamState(state, ctx),
      reloadCredentials: createChannelCredentialReload({
        client, config, load: () => loadChannelConfig(ctx.cwd), self, trust, receipt, activity: () => activity,
      }),
      streamObserver: receipt,
      log: (message) => {
        if (ctx.hasUI) ctx.ui.notify(message, "warning");
      },
    }).catch((error) => {
      if (signal.aborted) return;
      const message = error instanceof Error ? error.message : String(error);
      const diagnostic = `aweb channel stopped: ${message}`;
      console.warn(diagnostic);
      if (ctx.hasUI) ctx.ui.notify(diagnostic, "warning");
      if (ctx.hasUI) {
        const theme = ctx.ui.theme;
        ctx.ui.setStatus("aweb-channel", `${theme.fg("error", "✕")} ${theme.fg("dim", "aweb disconnected")}`);
      }
    }).finally(() => receipt.onClose());
  });
}

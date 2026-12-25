// Whether the agent hears its mail, for whoever looks at it: while its event stream is not open, the
// agent's home holds an `attention` claim with the reason (framework/docs/desktop-cli-api.md, "Waiting on
// you"), which `status` prints and the apps show as "Needs you". A stream that comes back soon, such as
// over a restart of the service, is not said.
import { spawn } from "node:child_process";
import { isAbsolute } from "node:path";
import type { EventStreamState } from "./api/events.js";

const PRODUCER = "aweb.messaging";
/** How long the stream may be away before it is said. */
export const DEAF_AFTER_MS = 20_000;
const MESSAGE_MAX = 200;
const CALL_MS = 10_000;
/** How long after a call that failed it is made again. */
const RETRY_MS = 60_000;

type Environment = Record<string, string | undefined>;
interface HearingOptions {
  /** Whether the call of the kernel succeeded. */
  run?: (node: string, args: string[]) => Promise<boolean>;
  afterMs?: number;
}

export interface Hearing {
  state(state: EventStreamState): void;
  /** The listener itself ends for this reason. It is said when this resolves. */
  ended(reason: string): Promise<void>;
  /** The agent is stopped: nothing more is said. */
  stop(): void;
}

/** One line that `--message` takes: no control or invisible character, at most 200 characters. */
export function deafMessage(reason: string): string {
  const said = reason.replace(/[\p{C}\p{Zl}\p{Zp}\s]+/gu, " ").trim();
  const message = [...`It cannot hear its mail: ${said || "its connection to the service is not open"}`];
  return message.length > MESSAGE_MAX ? `${message.slice(0, MESSAGE_MAX - 1).join("")}…` : message.join("");
}

/**
 * Keeps the claim of the agent in whose home this process runs, by the kernel that its start named
 * (AWEB_STANDING_KERNEL, AWEB_STANDING_NODE, OATS_INSTANCE_HOME); without one, nothing is said. A call
 * that fails is made again after a minute, or at the next change, and never stops the listener.
 */
export function hearing(env: Environment, { run = callKernel, afterMs = DEAF_AFTER_MS }: HearingOptions = {}): Hearing {
  const [kernel, node, home] = [env.AWEB_STANDING_KERNEL ?? "", env.AWEB_STANDING_NODE ?? "", env.OATS_INSTANCE_HOME ?? ""];
  const able = [kernel, node, home].every((path) => isAbsolute(path));
  let timer: ReturnType<typeof setTimeout> | undefined, retry: ReturnType<typeof setTimeout> | undefined, stopped = false, reason = "";
  // A listener before this one may have left a claim: until the first call, what the home holds is not known.
  let wanted: string | null | undefined, held: string | null | undefined, settling: Promise<void> | undefined;
  const settle = async () => {
    while (wanted !== held) {
      const next = wanted;
      const args = next ? ["set", "--reason", "attention", `--message=${next}`] : ["clear"];
      if (!(await run(node, [kernel, "instance", "waiting", ...args, "--producer", PRODUCER, "--home", home, "--json"]))) {
        // It may have written all the same: what the home holds is not known.
        held = undefined;
        if (wanted !== next) continue;
        if (!stopped) retry = setTimeout(() => { void want(wanted ?? null); }, RETRY_MS).unref();
        return;
      }
      held = next;
    }
  };
  const want = (message: string | null): Promise<void> => {
    wanted = message;
    clearTimeout(retry);
    if (!able) return Promise.resolve();
    settling ??= settle().finally(() => { settling = undefined; });
    return settling;
  };
  const soon = () => { clearTimeout(timer); timer = undefined; };
  const away = (why: string | undefined) => {
    reason = why || reason;
    if (wanted) { void want(deafMessage(reason)); return; }
    timer ??= setTimeout(() => { timer = undefined; void want(deafMessage(reason)); }, afterMs);
    timer.unref();
  };
  away(undefined);
  return {
    state({ state, cause, detail }) {
      if (state === "disconnected") away(detail || cause);
      else if (state === "refused") { soon(); void want(deafMessage(detail || cause || "")); }
      else { soon(); reason = ""; void want(null); }
    },
    ended(why) { soon(); return want(deafMessage(why)); },
    stop() { stopped = true; soon(); clearTimeout(retry); },
  };
}

function callKernel(node: string, args: string[]): Promise<boolean> {
  return new Promise((done) => {
    const child = spawn(node, args, { stdio: "ignore", timeout: CALL_MS });
    child.once("error", () => done(false));
    child.once("close", (code) => done(code === 0));
  });
}

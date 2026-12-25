// Whether the agent hears its mail, for whoever looks at it: while its event stream is not open, the
// agent's home holds an `attention` claim of this capability with the reason (framework/docs/
// desktop-cli-api.md, "Waiting on you"), which `status` prints and the apps show as "Needs you". A
// stream that comes back soon, such as over a restart of the service, is not said.
import { spawn } from "node:child_process";
import { isAbsolute } from "node:path";

export const PRODUCER = "aweb.messaging";
/** How long the stream may be away before it is said. */
export const DEAF_AFTER_MS = 20_000;
const MESSAGE_MAX = 200;
const CALL_MS = 10_000;

/** What the kernel gives a start hook, under the names that the agent's own environment keeps. */
export const kernelEnv = (env) => (env.OATS_CLI_BIN && env.OATS_NODE_BIN ? { AWEB_STANDING_KERNEL: env.OATS_CLI_BIN, AWEB_STANDING_NODE: env.OATS_NODE_BIN } : {});

/** One line that `--message` takes: no control or invisible character, at most 200 characters. */
export function deafMessage(reason) {
  const said = String(reason ?? "").replace(/[\p{C}\p{Zl}\p{Zp}\s]+/gu, " ").trim();
  const message = [...`It cannot hear its mail: ${said || "its connection to the service is not open"}`];
  return message.length > MESSAGE_MAX ? `${message.slice(0, MESSAGE_MAX - 1).join("")}…` : message.join("");
}

/**
 * The claim of one agent's home. `heard()`: its stream is open. `lost(reason)`: it is not, now;
 * `refused(reason)`: the service will not open it. With no kernel or home in the environment, nothing
 * is said. A call that fails is made again at the next change; it never stops the agent.
 */
export function hearing(env, { run = callKernel, setTimer = setTimeout, clearTimer = clearTimeout, afterMs = DEAF_AFTER_MS } = {}) {
  const kernel = env.AWEB_STANDING_KERNEL || "", node = env.AWEB_STANDING_NODE || "", home = env.OATS_INSTANCE_HOME || "";
  const able = [kernel, node, home].every((path) => isAbsolute(path));
  let timer = null, reason = "", wanted = null, held = null, calling = false;
  const settle = async () => {
    if (calling) return;
    calling = true;
    while (wanted !== held) {
      const next = wanted;
      const args = next === null ? ["clear"] : ["set", "--reason", "attention", `--message=${next}`];
      if (!(await run(node, [kernel, "instance", "waiting", ...args, "--producer", PRODUCER, "--home", home, "--json"]))) break;
      held = next;
    }
    calling = false;
  };
  const want = (message) => { wanted = message; if (able) void settle(); };
  const stop = () => { if (timer) clearTimer(timer); timer = null; };
  const lost = (why) => {
    reason = why || reason;
    if (wanted !== null) return want(deafMessage(reason));
    timer ??= setTimer(() => { timer = null; want(deafMessage(reason)); }, afterMs);
    timer.unref?.();
  };
  return {
    lost,
    refused(why) { stop(); reason = why || reason; want(deafMessage(reason)); },
    heard() { stop(); reason = ""; want(null); },
    stop,
  };
}

function callKernel(node, args) {
  return new Promise((done) => {
    const child = spawn(node, args, { stdio: "ignore", timeout: CALL_MS });
    child.once("error", () => done(false));
    child.once("close", (code) => done(code === 0));
  });
}

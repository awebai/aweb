// How an agent's mail reaches it while it runs, whatever it speaks by: its own seat, or the grant of a
// permanent agent's run. A harness that loads aweb's own channel holds the agent's stream itself; any other is
// woken by the standing wake broker, which types into its session.
import { existsSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { isStreamBridge } from "./stream-bridge.mjs";
import { claudeOptions, makeMessagesFolder, shellQuoted } from "./unasked.mjs";

// The harnesses that load aweb's own channel, built into this capability (scripts/check-aweb-channel-plugin.sh)
// and so in every home that has it: the seat's binding names that delivery, and the launch loads it.
// Claude Code's plugin is packages/channel-standing (Claude names a plugin loaded from a directory
// `@inline`); pi's extension is packages/pi-standing, and since pi also loads any copy its own
// settings install, the launch names its copy (AWEB_STANDING_PI_EXTENSION) and only that one serves
// the seat. Any other harness is woken by the broker.
const PI_EXTENSION = fileURLToPath(new URL("../pi-extension/index.js", import.meta.url));
const CLAUDE_PLUGIN = fileURLToPath(new URL("../plugin", import.meta.url));
export const NATIVE = {
  __proto__: null,
  claude: { delivery: "native-channel", launch: `--plugin-dir ${shellQuoted(CLAUDE_PLUGIN)} --dangerously-load-development-channels plugin:aweb-channel-standing@inline`, env: {}, file: `${CLAUDE_PLUGIN}/.mcp.json` },
  pi: { delivery: "native-pi", launch: `--extension ${shellQuoted(PI_EXTENSION)}`, env: { AWEB_STANDING_PI_EXTENSION: PI_EXTENSION }, file: PI_EXTENSION },
};

/** The hook's answer for an agent that speaks by `identityHome` with the client `client`, in a harness that holds
 *  its stream itself, or a refusal when its channel is not here; null when the broker has to wake it, which then needs a registration. */
export function channelAnswer(env, client, identityHome) {
  const harness = env.OATS_HARNESS, channel = NATIVE[harness];
  // With these `aweb channel stdio` says in the agent's home that it cannot hear its mail
  // (packages/channel-core hearing.ts); a kernel older than the variables gives none.
  const kernelEnv = env.OATS_CLI_BIN && env.OATS_NODE_BIN ? { AWEB_STANDING_KERNEL: env.OATS_CLI_BIN, AWEB_STANDING_NODE: env.OATS_NODE_BIN } : {};
  const agentEnv = { ...agentEnvOf(client, identityHome), ...kernelEnv };
  const home = dirname(identityHome);
  if (harness === "claude" && env.OATS_LAUNCH_PREVIEW !== "1") {
    const why = makeMessagesFolder(home);
    if (why) return { ok: false, code: "messages_folder", message: why };
  }
  // aweb's channel in the harness holds the agent's own stream, so the broker has nothing to
  // register: two would deliver each message twice. (AWEB_DELIVERY: never another program's session setting.)
  // Where the launch runs the stream bridge in place of Claude (bin/claude-stream.mjs, as a launch
  // configuration's executable), the bridge holds that stream: Claude gets no channel, so the
  // launcher waits for no development-channel prompt.
  if (harness === "claude" && isStreamBridge(env.OATS_HARNESS_EXECUTABLE)) return { ok: true, env: { ...agentEnv, AWEB_DELIVERY: "stream" }, launch: { claude: claudeOptions(client, home) } };
  // A harness given a channel that is not there starts all the same, and hears nothing.
  if (channel && !existsSync(channel.file)) return { ok: false, code: "channel_missing", message: `the agent would hear no message: ${channel.file} is missing. Install aweb again, then run the same command` };
  if (channel) return { ok: true, env: { ...agentEnv, ...channel.env, AWEB_DELIVERY: "channel" }, launch: { [harness]: harness === "claude" ? `${claudeOptions(client, home)} ${channel.launch}` : channel.launch } };
  return null;
}
/** What every launch of an agent has: its client and the home it speaks from. */
export const agentEnvOf = (client, identityHome) => ({ AWEB_STANDING_CLIENT: client, AWEB_STANDING_IDENTITY_HOME: identityHome });

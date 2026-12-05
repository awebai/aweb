#!/usr/bin/env node
// The aweb channel for a standing seat: a Claude Code plugin of its own
// (aweb-channel-standing), beside the aw channel (aweb-channel), which it
// never replaces or activates. The seat's pinned aweb client runs the channel
// (`aweb channel stdio`) and this plugin relays it (runStandingRelay). It reads
// no aw configuration and no ./.aw, and serves nothing but the seat the
// framework selected.
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { selectDeliveryMode } from "@awebai/channel-core";
import { notifyClaudeAwakening } from "../../channel/src/claude.js";
import {
  runStandingRelay,
  selectStandingSeat,
  standingChannelInstructions,
  standingExternalDeliveryInstructions,
} from "../../channel/src/standing.js";

const SERVER_NAME = "aweb-channel-standing";

async function main() {
  const seat = selectStandingSeat(process.env);
  if (!seat) {
    throw new Error("no standing seat: AWEB_STANDING_IDENTITY_HOME and AWEB_STANDING_CLIENT are not set (this plugin serves only a standing seat; the aw channel is the aweb-channel plugin)");
  }
  // Delivery stays exclusive: when something else on the host delivers, no
  // stream is started.
  const delivery = selectDeliveryMode(process.env);
  if (delivery.warning) console.error(delivery.warning);
  if (delivery.mode === "session") {
    console.error("[aw-channel-standing] AWEB_DELIVERY=session — delivery is external. This plugin will not start the standing channel or deliver channel notifications.");
    const external = new Server({ name: SERVER_NAME, version: "0.1.0" }, { capabilities: {}, instructions: standingExternalDeliveryInstructions() });
    await external.connect(new StdioServerTransport());
    for (const signal of ["SIGINT", "SIGTERM"] as const) {
      process.once(signal, () => process.kill(process.pid, signal));
    }
    return;
  }
  const abort = new AbortController();
  process.once("SIGINT", () => abort.abort());
  process.once("SIGTERM", () => abort.abort());
  process.stdin.once("end", () => abort.abort());
  const mcp = new Server(
    { name: SERVER_NAME, version: "0.1.0" },
    { capabilities: { experimental: { "claude/channel": {} } }, instructions: standingChannelInstructions() },
  );
  await mcp.connect(new StdioServerTransport());
  await runStandingRelay({
    seat,
    notify: (awakening) => notifyClaudeAwakening(mcp, awakening),
    signal: abort.signal,
    log: (message) => console.error(message),
  });
  // The host shut the plugin down and the channel is reaped: release stdin so
  // the process ends.
  await mcp.close();
}

main().catch((error) => {
  console.error(`[aw-channel-standing] fatal: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});

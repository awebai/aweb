// How a Claude Code channel plugin tells Claude: an awakening is a channel notification, and a
// change of the event stream's state is operator diagnostics on stderr, never
// Claude's input. Shared by the aw channel and the standing edition; it has no
// effects of its own.
import { formatEventStreamState, type EventStreamState } from "./api/events.js";
import type { ChannelAwakening } from "./channel.js";

/** The MCP server that sends Claude its notifications (the SDK's Server). */
export interface ClaudeNotifier {
  notification(notification: { method: string; params: Record<string, unknown> }): Promise<void>;
}

export function notifyClaudeAwakening(mcp: ClaudeNotifier, awakening: ChannelAwakening) {
  return mcp.notification({
    method: "notifications/claude/channel",
    params: { content: awakening.content, meta: awakening.meta },
  });
}

export function handleClaudeStreamState(
  state: EventStreamState,
  log: (message: string) => void = console.error,
): void {
  if (state.state === "connected") return;
  log(formatEventStreamState(state));
}

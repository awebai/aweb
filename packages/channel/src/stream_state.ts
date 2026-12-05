import { formatEventStreamState, type EventStreamState } from "@awebai/channel-core";

/** A change of the event stream's state is operator diagnostics on stderr, never Claude's input. */
export function handleClaudeStreamState(
  state: EventStreamState,
  log: (message: string) => void = console.error,
): void {
  if (state.state === "connected") return;
  log(formatEventStreamState(state));
}

/** What Claude Code says of itself in its config folder (lib/harness-prompt.mjs), for a fixture's
 *  fake Claude: `<folder>/sessions/<pid>.json`. */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export function writeClaudeStatus(folder, pid, { status = "idle", waitingFor, since = 1 } = {}) {
  mkdirSync(join(folder, "sessions"), { recursive: true });
  writeFileSync(join(folder, "sessions", `${pid}.json`), JSON.stringify({ pid: Number(pid), kind: "interactive", status, ...(waitingFor ? { waitingFor } : {}), statusUpdatedAt: since }));
}

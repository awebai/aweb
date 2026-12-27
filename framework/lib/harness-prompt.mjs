/** lib/harness-prompt.mjs — whether the harness in an agent's pane waits for a message, read before
 *  anything is typed into it (lib/session-input.mjs): an Enter over a prompt of the harness's own
 *  answers that prompt, and a permission prompt's first choice is Yes.
 *
 *  Claude Code says so itself: while it runs it keeps `<config folder>/sessions/<pid>.json`, whose
 *  `status` is `idle` at its input line, `shell` there with a background command still running,
 *  `busy` during a turn, and `waiting` while it shows a permission prompt, a question, or any menu
 *  or dialog a person opened (seen on Claude Code 2.1.334).
 *
 *  Codex and pi say when a turn starts and ends (lib/turn-activity.mjs turnBoundary), and ask their
 *  person only during one: between two turns they wait for a message. Before the first turn of a
 *  start nothing is known, and Codex may be asking whether to trust the folder: null, as for a
 *  Claude whose file cannot be found or read, and for any other harness. */
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { TURN_EVENT, turnBoundary } from "./turn-activity.mjs";

/** Why nothing is typed into an agent on `harness`, whose word harnessPrompt cannot read; null for one
 *  that says when it waits for a message. */
export const nothingTells = (harness) => ["claude", "codex", "pi"].includes(harness) ? null
  : `${harness ? `its harness, ${harness},` : "its harness"} does not say when it waits for a message, and an Enter would answer any prompt it shows`;

/** The processes of a pane, its own first, then its descendants, nearest first; its own alone when
 *  the process table cannot be read. */
function paneProcesses(panePid, exec) {
  const found = [panePid];
  let rows = [];
  try {
    rows = exec("ps", ["-axo", "pid=,ppid="], { encoding: "utf8", timeout: 10000, maxBuffer: 4 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] })
      .split("\n").map((line) => line.trim().split(/\s+/));
  } catch { /* the pane's own process is still one to look for */ }
  for (let i = 0; i < found.length; i++) {
    for (const [pid, ppid] of rows) if (ppid === found[i] && !found.includes(pid)) found.push(pid);
  }
  return found;
}

/** A reader of what the harness of the home recorded in `meta` says → a function of the pane's own
 *  process id, giving `{ status, waitingFor, since }` (`since` changes whenever `status` is set
 *  again) or null when it does not say. `home` and its start's instant `startedAt` are what Codex and
 *  pi are read by; without them they do not say. */
export function harnessPrompt(meta, { exec = execFileSync, env = process.env, home, startedAt } = {}) {
  if (home && ["codex", "pi"].includes(meta?.harness)) return () => {
    const last = turnBoundary(home, { startedAt, harness: meta.harness });
    return last && { status: last.event === TURN_EVENT.END ? "idle" : "busy", since: last.at };
  };
  if (meta?.harness !== "claude") return () => null;
  const launch = meta.launch ?? {};
  const folders = [launch.env?.CLAUDE_CONFIG_DIR, launch.hooks?.env?.CLAUDE_CONFIG_DIR, env.CLAUDE_CONFIG_DIR, join(homedir(), ".claude")]
    .filter((folder) => typeof folder === "string" && folder);
  const readFile = (path) => {
    try {
      const said = JSON.parse(readFileSync(path, "utf8"));
      return said?.kind === "interactive" && typeof said.status === "string" && Number.isFinite(said.statusUpdatedAt) ? { status: said.status, waitingFor: said.waitingFor, since: said.statusUpdatedAt } : null;
    } catch { return null; }
  };
  let file;
  return (panePid) => {
    if (file) return readFile(file);
    if (!/^\d+$/.test(panePid ?? "")) return null;
    for (const pid of paneProcesses(panePid, exec)) {
      for (const folder of folders) {
        const path = join(folder, "sessions", `${pid}.json`), said = readFile(path);
        if (said) { file = path; return said; }
      }
    }
    return null;
  };
}

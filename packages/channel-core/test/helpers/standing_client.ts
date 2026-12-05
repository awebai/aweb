import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * A stand-in for the pinned aweb client: an executable that logs each argv it
 * is run with. As `channel stdio` it writes the given stdout lines and the
 * given stderr text, then exits as told, or waits for a signal and logs it.
 * As `mail ack` it exits with the given status, or, told to hang, logs its pid
 * and waits until it is killed, ignoring SIGTERM when told to.
 */
export interface StandingClientScript {
  lines?: string[];
  /** Waits this long before writing the lines. */
  linesDelayMs?: number;
  stderr?: string;
  /** "wait" keeps the channel running until it is signalled. */
  exit?: number | "wait" | NodeJS.Signals;
  ackExit?: number;
  ackHang?: boolean;
  ackIgnoresTerm?: boolean;
  /** Logs the channel's own pid, so a test can end it. */
  logChannelPid?: boolean;
}

export interface StandingClient {
  path: string;
  home: string;
  calls: () => string[][];
  cleanup: () => void;
}

export function standingClient(script: StandingClientScript = {}): StandingClient {
  const dir = mkdtempSync(join(tmpdir(), "aweb-standing-client-"));
  const log = join(dir, "calls.jsonl");
  const home = join(dir, "seat-home");
  const path = join(dir, "aweb");
  writeFileSync(path, `#!/usr/bin/env node
const { appendFileSync } = require("node:fs");
const script = ${JSON.stringify(script)};
const argv = process.argv.slice(2);
appendFileSync(${JSON.stringify(log)}, JSON.stringify(argv) + "\\n");
if (argv.includes("ack")) {
  if (!script.ackHang) process.exit(script.ackExit ?? 0);
  if (script.ackIgnoresTerm) process.on("SIGTERM", () => {});
  appendFileSync(${JSON.stringify(log)}, JSON.stringify(["ack-pid", String(process.pid)]) + "\\n");
  setInterval(() => {}, 1000);
} else {
if (script.logChannelPid) appendFileSync(${JSON.stringify(log)}, JSON.stringify(["channel-pid", String(process.pid)]) + "\\n");
setTimeout(() => {
for (const line of script.lines ?? []) process.stdout.write(line + "\\n");
if (script.stderr) process.stderr.write(script.stderr);
const exit = script.exit ?? "wait";
if (exit === "wait") {
  for (const signal of ["SIGTERM", "SIGINT"]) process.on(signal, () => { appendFileSync(${JSON.stringify(log)}, JSON.stringify(["signalled", signal]) + "\\n"); process.exit(0); });
  setInterval(() => {}, 1000);
} else if (typeof exit === "string") {
  process.stdout.write("", () => process.kill(process.pid, exit));
} else {
  process.stdout.write("", () => process.exit(exit));
}
}, script.linesDelayMs ?? 0);
}
`);
  chmodSync(path, 0o755);
  return {
    path,
    home,
    calls: () => (existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").filter(Boolean).map((line) => JSON.parse(line) as string[]) : []),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

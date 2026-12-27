import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * A stand-in for the pinned aweb client: an executable that logs each argv it
 * is run with. As `channel stdio` it writes the given stdout lines and the
 * given stderr text, then exits as told, or waits for a signal and logs it.
 * As anything else it exits with the given status.
 */
export interface StandingClientScript {
  lines?: string[];
  /** Waits this long before writing the lines. */
  linesDelayMs?: number;
  stderr?: string;
  /** "wait" keeps the channel running until it is signalled. */
  exit?: number | "wait" | NodeJS.Signals;
  ackExit?: number;
}

export interface StandingClient {
  path: string;
  home: string;
  calls: () => string[][];
  /** What the channel was told about marking chat read. */
  chatRead: () => string;
  cleanup: () => void;
}

export function standingClient(script: StandingClientScript = {}): StandingClient {
  const dir = mkdtempSync(join(tmpdir(), "aweb-standing-client-"));
  const log = join(dir, "calls.jsonl");
  const chatRead = join(dir, "chat-read");
  const home = join(dir, "seat-home");
  const path = join(dir, "aweb");
  writeFileSync(path, `#!/usr/bin/env node
const { appendFileSync, writeFileSync } = require("node:fs");
const script = ${JSON.stringify(script)};
const argv = process.argv.slice(2);
const exit = script.exit ?? "wait";
// Before anything that a test can see: a test sends the signal as soon as it reads a line.
if (argv.includes("stdio") && exit === "wait") {
  for (const signal of ["SIGTERM", "SIGINT"]) process.on(signal, () => { appendFileSync(${JSON.stringify(log)}, JSON.stringify(["signalled", signal]) + "\\n"); process.exit(0); });
}
appendFileSync(${JSON.stringify(log)}, JSON.stringify(argv) + "\\n");
if (!argv.includes("stdio")) {
  process.exit(script.ackExit ?? 0);
} else {
writeFileSync(${JSON.stringify(chatRead)}, process.env.AWEB_CHANNEL_CHAT_READ ?? "");
setTimeout(() => {
for (const line of script.lines ?? []) process.stdout.write(line + "\\n");
if (script.stderr) process.stderr.write(script.stderr);
if (exit === "wait") {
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
    chatRead: () => readFileSync(chatRead, "utf8"),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

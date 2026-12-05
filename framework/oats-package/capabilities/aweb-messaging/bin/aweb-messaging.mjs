#!/usr/bin/env node
// aweb.messaging's hooks and readiness check. The kernel runs it as `node <this> <event>`:
//   spawn          the seat start (required; publishes its receipt on fd 3, reads acks on fd 4)
//   retire         reconciliation within the seat receipt, answered as the last JSON line
//   binding-check  the readiness check: one JSON request on stdin, one answer on stdout
// binding-normalize and binding-bind are declared because the binding interface names them; the
// kernel asks only for the check, and they refuse.
import { spawnSync } from "node:child_process";
import { readFileSync, readSync, writeSync } from "node:fs";
import { checkReadiness } from "../lib/readiness.mjs";
import { receiptPublisher } from "../lib/receipt.mjs";
import { retireSeat } from "../lib/seat-retire.mjs";
import { startSeat } from "../lib/seat-start.mjs";

const NATIVE_TIMEOUT_MS = 30_000;
const NATIVE_MAX_BYTES = 1024 * 1024;
// The client selects its home only from the arguments it is given, never from these.
const SELECTORS = ["AWEB_IDENTITY_HOME", "AWEB_STANDING_IDENTITY_HOME"];

/** One native command: its exit status and the one JSON document it printed, if any. */
function runNative(argv) {
  const env = { ...process.env };
  for (const k of SELECTORS) delete env[k];
  const r = spawnSync(argv[0], argv.slice(1), { env, encoding: "utf8", timeout: NATIVE_TIMEOUT_MS, maxBuffer: NATIVE_MAX_BYTES, stdio: ["ignore", "pipe", "pipe"] });
  let json = null;
  try { json = JSON.parse(r.stdout); } catch { json = null; }
  return { status: r.status ?? -1, json };
}

// One ack line from fd 4, a byte at a time, as the kernel's receipt channel is read
// (framework/test/spawn-hook-receipt.test.mjs, the PUBLISHER fixture's ack()).
function readAck() {
  let s = "";
  const b = Buffer.alloc(1);
  while (!s.endsWith("\n")) {
    if (readSync(4, b, 0, 1, null) === 0) return null;
    s += b.toString("utf8");
  }
  return JSON.parse(s);
}

const event = process.argv[2];
if (event === "spawn") {
  const publish = receiptPublisher({ write: (line) => writeSync(3, line), readAck });
  const answer = startSeat({ env: process.env, run: runNative, publish });
  if (!answer.ok) {
    // The kernel shows an operator a failed hook's last-line warning whole; stderr it cuts.
    const reason = `aweb.messaging: ${answer.code}: ${answer.message}`;
    process.stderr.write(`${reason}\n`);
    console.log(JSON.stringify({ warning: reason }));
    process.exit(1);
  }
} else if (event === "retire") {
  console.log(JSON.stringify(retireSeat(process.env)));
} else if (event === "binding-check" || event === "binding-normalize" || event === "binding-bind") {
  let req;
  try { req = JSON.parse(readFileSync(0, "utf8")); } catch { req = {}; }
  console.log(JSON.stringify(checkReadiness(req, process.env)));
} else {
  process.stderr.write(`aweb.messaging: no event ${event}\n`);
  process.exit(2);
}

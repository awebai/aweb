#!/usr/bin/env node
// aweb.messaging's hooks and readiness check. The kernel runs it as `node <this> <event>`:
//   spawn          the seat start (required; publishes its receipt on fd 3, reads acks on fd 4)
//   launch         every later start: a permanent agent's new grant; another agent's launch stays as recorded
//   retire         reconciliation within the seat receipt, answered as the last JSON line
//   upgrade        a move of this module moves the agent's client: plan answers {adopt}, apply
//                  {meta, env}, or exits 1 with its reason as the warning (lib/seat-upgrade.mjs)
//   binding-check  the readiness check: one JSON request on stdin, one answer on stdout
// binding-normalize and binding-bind are declared because the binding interface names them; the
// kernel asks only for the check, and they refuse.
import { readFileSync, readSync, writeSync } from "node:fs";
import { hasPermanentGrant, hasPermanentReceipt, relaunchPermanentRun, retirePermanentRun, startPermanentRun } from "../lib/permanent-run.mjs";
import { runNative } from "../lib/native.mjs";
import { checkReadiness } from "../lib/readiness.mjs";
import { recordedLaunch } from "../lib/recorded-launch.mjs";
import { receiptPublisher } from "../lib/receipt.mjs";
import { retireSeat } from "../lib/seat-retire.mjs";
import { startSeat } from "../lib/seat-start.mjs";
import { upgradeSeat } from "../lib/seat-upgrade.mjs";
import { writeCodexRules } from "../lib/unasked.mjs";

/** What a start in Codex writes into the home for `answer`, the hook's: its warnings, with why it could not. */
function withCodexRules(answer) {
  const client = answer.env?.AWEB_STANDING_CLIENT;
  if (process.env.OATS_HARNESS !== "codex" || process.env.OATS_LAUNCH_PREVIEW === "1" || !client) return answer.warning;
  const why = writeCodexRules(client, process.env.OATS_INSTANCE_HOME);
  return [answer.warning, why && `aweb.messaging: ${why}`].filter(Boolean).join(" ") || undefined;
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
  const settings = JSON.parse(process.env.OATS_SETTINGS || "{}");
  const answer = Object.hasOwn(settings, "permanent_run")
    ? startPermanentRun({ env: process.env, settings, origins: JSON.parse(process.env.OATS_SETTINGS_ORIGINS || "{}"), publish })
    : startSeat({ env: process.env, run: runNative, publish });
  if (!answer.ok) {
    // The kernel shows an operator a failed hook's last-line warning whole; stderr it cuts.
    const reason = `aweb.messaging: ${answer.code}: ${answer.message}`;
    process.stderr.write(`${reason}\n`);
    console.log(JSON.stringify({ warning: reason, refusal: answer.refusal }));
    process.exit(1);
  }
  // Every launch of the agent has these: its client, the home it speaks from, and, on Claude, the
  // channel its mail comes through.
  console.log(JSON.stringify({ env: answer.env, ...(answer.launch ? { launch: answer.launch } : {}), warning: withCodexRules(answer) }));
} else if (event === "launch") {
  let receipt;
  try { receipt = JSON.parse(process.env.OATS_META || "{}"); } catch { receipt = null; }
  if (!hasPermanentReceipt(receipt) && process.env.OATS_LAUNCH_UNCHANGED === "1") console.log(JSON.stringify({ unchanged: true, warning: withCodexRules(recordedLaunch(process.env)) }));
  else {
    const { ok, code, message, ...answer } = hasPermanentReceipt(receipt) ? relaunchPermanentRun(process.env, receipt) : recordedLaunch(process.env);
    if (!ok) {
      const reason = `aweb.messaging: ${code}: ${message}`;
      process.stderr.write(`${reason}\n`);
      console.log(JSON.stringify({ warning: reason }));
      process.exit(1);
    }
    console.log(JSON.stringify({ ...answer, warning: withCodexRules(answer) }));
  }
} else if (event === "retire") {
  let receipt;
  try { receipt = JSON.parse(process.env.OATS_META || "{}"); } catch { receipt = null; }
  const settings = JSON.parse(process.env.OATS_SETTINGS || "{}");
  const answer = Object.hasOwn(settings, "permanent_run") || hasPermanentReceipt(receipt) || hasPermanentGrant(process.env.OATS_INSTANCE_HOME)
    ? retirePermanentRun(process.env, receipt) : retireSeat(process.env);
  console.log(JSON.stringify(answer));
} else if (event === "upgrade") {
  const { status, answer } = upgradeSeat(process.env);
  console.log(JSON.stringify(answer));
  process.exitCode = status;
} else if (event === "binding-check" || event === "binding-normalize" || event === "binding-bind") {
  let req;
  try { req = JSON.parse(readFileSync(0, "utf8")); } catch { req = {}; }
  console.log(JSON.stringify(checkReadiness(req, process.env)));
} else {
  process.stderr.write(`aweb.messaging: no event ${event}\n`);
  process.exit(2);
}

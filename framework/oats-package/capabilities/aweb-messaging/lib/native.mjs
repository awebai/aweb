// One run of the pinned client, as the hooks run it.
import { spawnSync } from "node:child_process";

const NATIVE_MAX_BYTES = 1024 * 1024;
// The client selects its home only from the arguments it is given, never from these.
const SELECTORS = ["AWEB_IDENTITY_HOME", "AWEB_STANDING_IDENTITY_HOME"];

/** One native command, within its time limit, which it is told (AWEB_STEP_LIMIT_MS) so that it
 *  starts no wait it would be ended in: its exit status, the one JSON document it printed,
 *  if any, its stdout as printed, and what it said on stderr. A run ended by its limit or a signal
 *  has the status -1. */
export function runNative(argv, { timeoutMs, input, ownerFD = null }) {
  const env = { ...process.env };
  for (const k of SELECTORS) delete env[k];
  env.AWEB_STEP_LIMIT_MS = String(timeoutMs);
  const stdio = [input === undefined ? "ignore" : "pipe", "pipe", "pipe"];
  if (ownerFD !== null) stdio.push(ownerFD);
  const r = spawnSync(argv[0], argv.slice(1), { env, encoding: "utf8", timeout: timeoutMs, maxBuffer: NATIVE_MAX_BYTES, input, stdio });
  let json = null;
  try { json = JSON.parse(r.stdout); } catch { json = null; }
  return { status: r.status ?? -1, json, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

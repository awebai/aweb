// The seat's upgrade (OATS_EVENT=upgrade, framework/docs/capabilities.md, "The upgrade event"): a
// move of this module moves the agent's client with it. The kernel hands the settings the home
// records after the move (OATS_SETTINGS): a `--members` upgrade in an organisation directory names
// the running build's client there, and an undo the client of the record before the move. Both
// phases check that client and the seat: the receipt is this home's, the client is there with the
// bytes its digest pins and runs, and it reads the seat's identity home (a read that writes
// nothing). The apply then sets the launch's AWEB_STANDING_CLIENT to that client, and with it the
// kernel and the Node that say for this agent that it cannot hear its mail (lib/delivery.mjs), when
// the launch has them; a home whose start recorded none gets none. Nothing else: the seat receipt (OATS_META, its binding included) is answered as it is, and the seat's identity
// files, its threads and its wake registration (which names no client) are not touched. A check
// that fails refuses: the plan names the reason, and the agent keeps the client it has.
//
// The kernel says the direction (OATS_UPGRADE_DIRECTION). An undo back to a copy of this module that
// declares no upgrade hook runs this hook, the hook of the copy the undo leaves: it handles it, as
// the same checks of the client the undo goes back to (the previous record's, in OATS_SETTINGS), and
// says so (`undo: true`), which the kernel requires. The kernel restores the launch environment, the
// settings and the copy of the previous record together.
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { runNative } from "./native.mjs";
import { SEAT_HOME, STEPS } from "./receipt.mjs";
import { readHostSettings } from "./settings.mjs";

/** The time one read of the client may take: the hook's own limit is the kernel's 120 s. */
export const UPGRADE_READ_TIMEOUT_MS = 30_000;
const REMEDY = "the agent keeps its client; install the build's client, or respawn the agent to change it";

const refuse = (reason) => ({ ok: false, reason: `aweb.messaging: ${reason}` });

function digestOf(path) {
  try { return createHash("sha256").update(readFileSync(path)).digest("hex"); } catch { return null; }
}

/** What the move needs, checked: `{ ok: true, client, seatHome }`, or `{ ok: false, reason }`. */
export function checkMove(env, run = runNative) {
  let meta, settings, origins;
  try { meta = JSON.parse(env.OATS_META || "{}"); } catch { return refuse("the seat receipt (OATS_META) is not JSON"); }
  if (meta?.v !== 1 || !meta.binding || !meta.steps || !STEPS.every((s) => meta.steps[s]?.state)) {
    return refuse("the home holds no seat receipt that this capability writes, so its client cannot move");
  }
  let home;
  try { home = realpathSync(env.OATS_INSTANCE_HOME); } catch { return refuse(`the instance home ${env.OATS_INSTANCE_HOME} cannot be read`); }
  const seatHome = join(home, SEAT_HOME);
  if (meta.binding.instance_home !== home) return refuse(`the seat was bound at ${meta.binding.instance_home}, and this home is ${home}`);
  if (meta.binding.seat_home !== seatHome) return refuse(`the seat receipt names the seat home ${JSON.stringify(meta.binding.seat_home ?? null)}, not ${seatHome}`);
  if (!lstatSync(seatHome, { throwIfNoEntry: false })?.isDirectory()) return refuse(`the seat home ${seatHome} is missing`);

  try { settings = JSON.parse(env.OATS_SETTINGS || "{}"); origins = JSON.parse(env.OATS_SETTINGS_ORIGINS || "{}"); } catch { return refuse("the settings handed to the upgrade are not JSON"); }
  const read = readHostSettings(settings, origins);
  if (!read.ok) return refuse(`${read.code}: ${read.message}`);
  const client = { path: read.settings.client_path, sha256: read.settings.client_sha256 };

  // The client: there, the bytes the digest pins, and it runs.
  const digest = digestOf(client.path);
  if (digest === null) return refuse(`the client ${client.path} is missing`);
  if (digest !== client.sha256) return refuse(`${client.path} is not the client whose digest the settings pin`);
  const version = run([client.path, "version", "--json"], { timeoutMs: UPGRADE_READ_TIMEOUT_MS });
  if (version.status !== 0 || typeof version.json?.version !== "string") return refuse(`the client ${client.path} does not run (version exited ${version.status})`);

  // The seat: the client reads its identity home. `who` reads the seat's identity and its chain,
  // and writes nothing; a client that cannot read the seat's files refuses them.
  const who = run([client.path, "--identity-home", seatHome, "who", "--json"], { timeoutMs: UPGRADE_READ_TIMEOUT_MS });
  if (who.status !== 0 || typeof who.json?.id !== "string") {
    const said = who.json?.error?.message ?? (who.stdout || "").trim().split("\n").at(-1) ?? "";
    return refuse(`the client ${version.json.version} cannot read the seat ${seatHome}${said ? `: ${said.slice(0, 300)}` : ` (who exited ${who.status})`}`);
  }
  return { ok: true, client, seatHome, meta };
}

/** The running build's kernel and Node, for a launch of this home that names them already: the kernel takes no other
 *  name from an upgrade. An undo names none: the kernel puts back what the record before the move has. */
function kernelOf(env) {
  if (!env.OATS_CLI_BIN || !env.OATS_NODE_BIN) return {};
  const { launch } = JSON.parse(readFileSync(join(env.OATS_INSTANCE_HOME, "instance.json"), "utf8"));
  const recorded = launch?.hooks?.contributions?.find((c) => c.capability === "aweb.messaging")?.env ?? [];
  return Object.fromEntries(Object.entries({ AWEB_STANDING_KERNEL: env.OATS_CLI_BIN, AWEB_STANDING_NODE: env.OATS_NODE_BIN }).filter(([name]) => recorded.includes(name)));
}

/** The upgrade hook's answer for its phase (OATS_UPGRADE_PHASE), and the exit status it ends with:
 *  plan answers `{adopt}`; apply answers `{meta, env}`, or exits 1 with the reason as its warning,
 *  which the kernel reads as the hook's refusal. */
export function upgradeSeat(env, run = runNative) {
  const phase = env.OATS_UPGRADE_PHASE;
  if (phase !== "plan" && phase !== "apply") return { status: 1, answer: { warning: "aweb.messaging: OATS_UPGRADE_PHASE must be plan or apply" } };
  // An older kernel names no direction: a move forward.
  const direction = env.OATS_UPGRADE_DIRECTION || "forward";
  if (direction !== "forward" && direction !== "undo") {
    const reason = `aweb.messaging: the upgrade's direction ${JSON.stringify(direction)} is neither forward nor undo`;
    return phase === "plan" ? { status: 0, answer: { adopt: false, reason, remedy: REMEDY } } : { status: 1, answer: { warning: reason } };
  }
  const undo = direction === "undo" ? { undo: true } : {};
  const checked = checkMove(env, run);
  if (phase === "plan") {
    return { status: 0, answer: checked.ok ? { adopt: true, ...undo } : { adopt: false, reason: checked.reason, remedy: REMEDY } };
  }
  if (!checked.ok) return { status: 1, answer: { warning: checked.reason } };
  return { status: 0, answer: { meta: checked.meta, env: { AWEB_STANDING_CLIENT: checked.client.path, ...(direction === "undo" ? {} : kernelOf(env)) }, ...undo } };
}

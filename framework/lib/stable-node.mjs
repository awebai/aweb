/** The one rule for a node path that is written into something that outlives
 *  the process (a unit, a harness's settings): a path that survives an upgrade
 *  of Node. The host timer's unit (lib/schedule-host.mjs) and OATS_NODE_BIN,
 *  which every hook, provider check and dispatched command receives, are both
 *  this rule's answer. It imports nothing of the kernel but framework-pair.mjs, which imports
 *  nothing, so any module can. */
import { realpathSync } from "node:fs";
import { isAbsolute, join, resolve, sep } from "node:path";
import { isFrameworkPair } from "./framework-pair.mjs";

/** A versioned Homebrew keg: <prefix>/Cellar/<formula>/<version>/…, gone at the next upgrade. */
const KEG = /^(.*)\/Cellar\/([^/]+)\/([^/]+)\//;

/** The installer's PATH entries a unit may carry. Dropped: entries inside an
 *  OATS instance home (an instance's `.oats/bin`, anything under
 *  `instanceHome`), entries inside a versioned Homebrew keg, and relative or
 *  empty entries. An entry missing today is kept: it may exist when the tick
 *  runs, and status reports it while it does not. */
export function unitPathEntries(envPath, { instanceHome = process.env.OATS_INSTANCE_HOME } = {}) {
  const home = instanceHome && isAbsolute(instanceHome) ? resolve(instanceHome) : null;
  const hazard = (entry) => {
    if (!entry || !isAbsolute(entry)) return true;
    const segments = entry.split(sep);
    if (segments.some((s, i) => s === ".oats" && segments[i + 1] === "bin")) return true;
    if (home && (resolve(entry) === home || resolve(entry).startsWith(home + sep))) return true;
    return KEG.test(entry.endsWith("/") ? entry : `${entry}/`);
  };
  return String(envPath || "").split(":").filter((entry) => !hazard(entry));
}

function realpathOrNull(p) { try { return realpathSync(p); } catch { return null; } }
/** A node path that survives a Homebrew upgrade. A keg's
 *  `<prefix>/opt/<formula>/bin/node` when it is this node, else the first
 *  `node` on the filtered PATH that is this node, else `execPath` with a
 *  warning that the path is not stable. The warning states the fact; the
 *  caller words what it loses (`consequence`) and what to do after installing
 *  a stable node (`remedy`). */
export function stableNode({ execPath = process.execPath, envPath = process.env.PATH || "", instanceHome = process.env.OATS_INSTANCE_HOME, consequence, remedy } = {}) {
  const real = realpathOrNull(execPath);
  const keg = real && KEG.exec(real);
  if (keg) {
    const opt = join(keg[1], "opt", keg[2], "bin", "node");
    if (realpathOrNull(opt) === real) return { node: opt };
  }
  for (const entry of unitPathEntries(envPath, { instanceHome })) {
    const candidate = join(entry, "node");
    if (real && realpathOrNull(candidate) === real) return { node: candidate };
  }
  return { node: execPath, warning: `the node path ${execPath} is not stable (no Homebrew opt link and no node on PATH resolves to it)${consequence ? `: ${consequence}` : ""}${remedy ? `; install a node with a stable path and ${remedy}` : ""}` };
}

let kernel = null;
/** The node this kernel starts its Node children with and hands as OATS_NODE_BIN: `node`, and
 *  `warning` (the rule's third case only), which a spawn and a start say, worded for a home's hooks.
 *  - Started by the native pair's launcher: process.execPath as given, the file the pair proved.
 *  - An inherited OATS_NODE_BIN that is process.execPath itself (a kernel a hook started under such
 *    a parent): kept. It cannot name any file but the one already running this kernel.
 *  - Otherwise the rule, on the kernel's own PATH.
 *  The rule reads the file system, so the answer is computed once for what it depends on, not once
 *  per hook. */
export function kernelNode() {
  const pair = isFrameworkPair(), inherited = process.env.OATS_NODE_BIN || "";
  const key = [pair, process.execPath, inherited, process.env.PATH || "", process.env.OATS_INSTANCE_HOME || ""].join("\0");
  if (kernel?.key !== key) {
    const answer = pair || inherited === process.execPath ? { node: process.execPath }
      : stableNode({ consequence: "what this home's hooks record with it stops working when it goes away", remedy: "restart the instance" });
    kernel = { key, answer };
  }
  return kernel.answer;
}

/** A stored hook command as the kernel runs it. A hook command is rendered once as
 *  `node '<abs script>' <args>` and kept in the home's record, where later events (retire, upgrade)
 *  find it; its leading `node` is this kernel's interpreter when it runs, never the first `node` on
 *  PATH, and the stored form names no interpreter that could outlive the start that proved it. A
 *  command that does not start with the word `node` runs as written. */
export function hookCommandLine(command) {
  if (typeof command !== "string" || !command.startsWith("node ")) return command;
  return `'${kernelNode().node.replace(/'/g, `'\\''`)}'${command.slice("node".length)}`;
}
/** Forget the answer kept for this process's node (lib/read-call.mjs READ_STATE): a process that
 *  answers many reads computes it again for each. */
export function resetKernelNode() { kernel = null; }

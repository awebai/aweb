/** The agents root a command works in: found by walking up from a directory (findRoot), or checked
 *  where one is named (ensureRoot), and its canonical spelling. A leaf (awebai/oats#1630): the hot reads
 *  resolve their scope without loading core.mjs, which re-exports these. */
import { existsSync, lstatSync } from "node:fs";
import { resolve, dirname, join, basename } from "node:path";
import { resolvedDeployment } from "./resolved-deployment.mjs";
import { oatsError } from "./errors.mjs";
import { ORG_FILE, canonicalDeploymentPath, deploymentAbove } from "./deployment-path.mjs";

// ---------- root discovery ----------
/** Closest agents/ walking up from `cwd`. A deployment whose agents/ was never
 * created has no root here; ensureRoot names the remedy. In an organisation's directory it is that
 * directory's own, whatever is nearer, above, or in PI_AGENTS_ROOT: an agent's shell may carry another's. */
export function findRoot(cwd = process.cwd()) {
  const deployment = deploymentAbove(cwd);
  if (deployment && existsSync(join(deployment, ORG_FILE))) { const own = join(deployment, "agents"); return existsSync(own) && lstatSync(own).isDirectory() ? own : undefined; }
  if (process.env.PI_AGENTS_ROOT) return resolve(process.env.PI_AGENTS_ROOT);
  let d = resolve(cwd);
  while (true) {
    if (basename(d) === "agents" && lstatSync(d).isDirectory()) return d;
    const candidate = join(d, "agents");
    if (existsSync(candidate) && lstatSync(candidate).isDirectory()) return candidate;
    const parent = dirname(d);
    if (parent === d) return undefined;
    d = parent;
  }
}

/**
 * Where a person learns how to start their organisation's first agent (the first-run analysis, T4c): which
 * soul a team offers is in aweb-org.yaml, which status reads (lib/first-agent.mjs); this module, which
 * every read loads, does not parse it.
 */
const NO_AGENTS_YET = "To see how to start the first one, run:\n\n  aweb status";

/** The canonical deployment root — where instance homes belong. */
export function canonicalAgentsRoot(root) { return canonicalDeploymentPath(root); }
export function ensureRoot(cwd) {
  const root = findRoot(cwd);
  if (!root) {
    const from = resolve(cwd ?? process.cwd());
    // Workspace model: an oats-local.yaml above `from` IS a deployment whose instance
    // root (<deployment>/agents/) was never created — name that remedy, not a v1 verb.
    const localDeployment = deploymentAbove(from);
    if (localDeployment && existsSync(join(localDeployment, ORG_FILE))) {
      // An organisation's directory before its first agent (the first-run analysis, T4c): the
      // commands that need an agent say there is none and how to start one.
      throw oatsError("E_NO_DEPLOYMENT", `You have no agents yet. ${NO_AGENTS_YET}`, { from, looked: ["agents/"], deployment: localDeployment, organisation: true });
    }
    if (localDeployment) {
      const file = join(localDeployment, "oats-local.yaml");
      throw oatsError("E_NO_DEPLOYMENT",
        `no instance root walking up from ${from}: ${file} names this deployment but ${join(localDeployment, "agents")} does not exist — mkdir ${join(localDeployment, "agents")} (or run \`oats sync --dir ${localDeployment}\`, which creates it)`,
        { from, looked: ["agents/"], deployment: localDeployment, local: file, remedy: `mkdir ${join(localDeployment, "agents")} (or run oats sync)` });
    }
    throw oatsError("E_NO_DEPLOYMENT",
      `no deployment found walking up from ${from}: no agents/ directory — run from the deployment (where oats-local.yaml lives; \`oats onboard\` creates one), or set PI_AGENTS_ROOT`,
      { from, looked: ["agents/"] });
  }
  // Deployment root ≠ invocation CWD: homes always land in the primary checkout.
  const canonical = canonicalAgentsRoot(root);
  resolvedDeployment(dirname(canonical), { canonical: true });
  return canonical;
}

export function workspaceOf(root) { return dirname(root); }

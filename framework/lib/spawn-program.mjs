import { dirname, join } from "node:path";
import { expandInlineValues } from "./argv.mjs";
import { launchConfigsAt, launchReportFor } from "./core.mjs";
import { isKernelCode } from "./errors.mjs";
import { agentDirOf, findSoulEntry, soulsOffered } from "./instance-resolution.mjs";
import { launchLayers } from "./launch-preference.mjs";
import { discoverOrStandalone } from "./member-clone.mjs";
import { remoteCacheDirOf } from "./remote.mjs";
import { soulKeyOf } from "./teams.mjs";
import { loadLocal } from "./workspace.mjs";

/** Why this computer cannot run what `spawn` with the words `args` (its soul first) would start in `dir`,
 *  `{ code, message, fix }`, or null. It makes nothing, and what it cannot read is the spawn's own to say. */
export async function spawnProgramProblem(dir, args) {
  const { argv } = expandInlineValues(["spawn", ...args]);
  const value = (flag) => argv.includes(flag) ? argv[argv.indexOf(flag) + 1] : undefined;
  if ((value("--backend") ?? "tmux") !== "tmux") return null; // A session provider runs the program itself.
  const cacheDir = remoteCacheDirOf(process.env), remoteOptions = cacheDir ? { cacheDir } : {};
  let layers, launchConfigs, deployment, cwd;
  try {
    const { local, path } = loadLocal(dir);
    const discovery = await discoverOrStandalone(local, { deployment: dirname(path), remoteOptions });
    const entry = findSoulEntry(discovery, args[0]);
    layers = launchLayers({ definition: entry.definition, entry, key: soulKeyOf(entry), local, offered: soulsOffered(discovery) });
    deployment = dirname(path);
    // A permanent agent's home has the agent's name.
    cwd = join(deployment, "agents", agentDirOf(entry), "instances", value("--permanent"));
  } catch (e) {
    if (isKernelCode(e?.code)) return null;
    throw e;
  }
  try { launchConfigs = launchConfigsAt(deployment); }
  catch (e) {
    if (isKernelCode(e?.code)) return { code: e.code, message: e.message, fix: "" };
    throw e;
  }
  return launchReportFor({ layers, flags: { harness: value("--harness"), launchConfig: value("--launch-config") }, launchConfigs, contextDir: deployment, cwd }).problem ?? null;
}

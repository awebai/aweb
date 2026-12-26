import { dirname } from "node:path";
import { expandInlineValues } from "./argv.mjs";
import { launchConfigsAt, launchReportFor } from "./core.mjs";
import { findSoulEntry, soulsOffered } from "./instance-resolution.mjs";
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
  const cacheDir = remoteCacheDirOf(process.env), remoteOptions = cacheDir ? { cacheDir } : {};
  let layers, launchConfigs;
  try {
    const { local, path } = loadLocal(dir);
    const discovery = await discoverOrStandalone(local, { deployment: dirname(path), remoteOptions });
    const entry = findSoulEntry(discovery, args[0]);
    layers = launchLayers({ definition: entry.definition, entry, key: soulKeyOf(entry), local, offered: soulsOffered(discovery) });
    launchConfigs = launchConfigsAt(dirname(path));
  } catch (e) {
    if (typeof e?.code === "string" && e.code.startsWith("E_")) return null;
    throw e;
  }
  return launchReportFor({ layers, flags: { harness: value("--harness"), launchConfig: value("--launch-config") }, launchConfigs, contextDir: dir }).problem ?? null;
}

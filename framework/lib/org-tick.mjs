/** lib/org-tick.mjs — which organisation directories the host timer ticks, for the native pair's
 *  `aweb machine add`, `aweb wake service install` and `aweb wake service remove` (docs/design/aweb-cli.md section 2.8.2). The timer is
 *  lib/schedule-host.mjs's and the registry lib/schedule.mjs's; this only decides when to use them. */
import { existsSync } from "node:fs";
import { join } from "node:path";
import { machineHere } from "./automations.mjs";
import { ORG_FILE, deploymentAbove } from "./deployment-path.mjs";
import { readRegistry, registerWorkspace } from "./schedule.mjs";
import { hostUnitStatus, installHostUnit, renewHostUnit, uninstallHostUnit } from "./schedule-host.mjs";

/** The line a machine added outside an organisation's directory is told. */
export const ELSEWHERE = "run aweb machine add in your organization's directory to run its automations here";

/** Registers the organisation's directory `cwd` is in with the host timer and installs the timer, when its
 *  aweb-local.yaml names this machine; anywhere else nothing is registered or installed.
 *  → `{ directory, machine, warnings }`, or `{ directory, machine: null, reason }`. */
export function tickOrganisation(cwd, { exec } = {}) {
  const dir = deploymentAbove(cwd);
  if (!dir || !existsSync(join(dir, ORG_FILE))) return { directory: null, machine: null, reason: ELSEWHERE };
  const { machine, reason } = machineHere(dir);
  if (!machine) return { directory: dir, machine: null, reason: `${reason}; ${ELSEWHERE}` };
  registerWorkspace(dir);
  const { warnings } = installHostUnit({ exec });
  return { directory: dir, machine, warnings };
}

/** The host timer that an earlier version of aweb installed, renewed to run this one, while a directory is
 *  registered with it; on or off, it stays as it was. → `{ renewed, active, warnings }`, or `{ renewed: false, warnings: [], failed, organisations }`:
 *  why it could not be, and the organisations' directories in which `aweb machine add` installs it again. */
export function renewTick({ exec } = {}) {
  let organisations = [];
  try {
    const directories = readRegistry().workspaces;
    if (!directories.length) return { renewed: false, warnings: [] };
    organisations = directories.filter((dir) => existsSync(join(dir, ORG_FILE)) && machineHere(dir).machine);
    return renewHostUnit({ exec });
  } catch (e) { return { renewed: false, warnings: [], failed: e.message, organisations }; }
}

/** Removes the host timer when it ticks no directory any more. → `{ removed, directories }`: the directories
 *  still registered, which keep it. */
export function removeIdleTick({ exec } = {}) {
  const directories = readRegistry().workspaces;
  if (directories.length) return { removed: false, directories };
  const before = hostUnitStatus({ exec });
  if (!before.installed && !before.active) return { removed: false, directories };
  uninstallHostUnit({ exec });
  return { removed: true, directories };
}

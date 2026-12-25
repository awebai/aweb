/** lib/run-folder.mjs — the temporary folder of one run that renews or upgrades agents. It goes when the
 *  process ends. A signal that ends the process at once (SIGKILL, and SIGTERM for an upgrade) leaves it: so
 *  its name holds the process, and each later run removes what such a one left. */
import { lstatSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runs } from "./live-swap.mjs";

const LEFT = /^oats-(?:renew|upgrade-plan)-(\d+)-[A-Za-z0-9]{6}$/, LEFT_MS = 3_600_000;

/** Makes the folder of a run → `{ dir, remove }`. `kind`: "renew" or "upgrade-plan". `within`: the folder of
 *  the run that this one is a part of. */
export function runFolder(kind, within = null) {
  if (!within) removeLeft();
  const dir = mkdtempSync(join(within ?? tmpdir(), `oats-${kind}-${process.pid}-`));
  const remove = () => { process.off("exit", remove); rmSync(dir, { recursive: true, force: true }); };
  process.once("exit", remove);
  return { dir, remove };
}

/** Removes a folder whose process is gone and that is old for an hour (a process of another container that
 *  shares the temporary folder looks gone too). No fault here stops a run. */
function removeLeft(now = Date.now()) {
  let names = [];
  try { names = readdirSync(tmpdir()); } catch { /* a folder that this user can write in and not list */ }
  for (const name of names) {
    const pid = LEFT.exec(name)?.[1], dir = join(tmpdir(), name);
    try {
      if (!pid || runs(Number(pid))) continue;
      const at = lstatSync(dir);
      if (at.isDirectory() && at.uid === process.getuid?.() && now - at.mtimeMs > LEFT_MS) rmSync(dir, { recursive: true, force: true });
    } catch { /* gone, or it cannot be removed */ }
  }
}

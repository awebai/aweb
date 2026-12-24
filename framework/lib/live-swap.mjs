/** lib/live-swap.mjs — replaces files of a home while its agent runs (feature live-rules). A leaf.
 *
 *  An upgrade of a stopped home swaps the whole module and skill trees (lib/materialize.mjs). Here the
 *  agent may read any file at any moment, so only what changed is replaced: a file by one rename over
 *  the old one, a directory by two renames beside each other, and each of them one time. All new bytes
 *  are on the disk before the first rename, and `swap.json` names every step. A process killed half way
 *  leaves that journal, and the next command that touches the home finishes the swap forward
 *  (finishSwap), so a home never stays between two versions. A step that fails puts the old ones back.
 *  Every caller holds the home's lifecycle claim. */
import { copyFileSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { writeFileAtomic } from "./write-file-atomic.mjs";
import { syncDirectory, syncFile } from "./write-through-private-file.mjs";

/** Everything that this feature keeps in a home: never the agent's work, so the kernel's digests of a
 *  home pass over it (lib/core.mjs KERNEL_HOME_STATE_DIRS). */
export const LIVE_DIR = join(".oats", "live");
/** A renewal's own folder: its process fills it with no claim on the home. */
const STAGING = /^staging-(\d+)-[a-f0-9]+$/;
export const stagingName = (random) => `staging-${process.pid}-${random}`;
/** Whether the process lives (another user's too). */
export const runs = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code !== "ESRCH"; } };
const journalOf = (home) => join(home, LIVE_DIR, "swap.json");
const there = (path) => { try { lstatSync(path); return true; } catch (e) { if (e.code === "ENOENT") return false; throw e; } };

function syncTree(path) {
  if (!lstatSync(path).isDirectory()) { if (lstatSync(path).isFile()) syncFile(path); return; }
  for (const name of readdirSync(path)) syncTree(join(path, name));
  syncDirectory(path);
}

/** One step: `path` (in the home) becomes `<staging>/new/<n>`, or goes when the step has no new bytes.
 *  Safe to run again after a process died anywhere in it. */
function step(home, staging, { path, file, gone }, n) {
  const target = join(home, path), next = join(staging, "new", String(n)), old = join(staging, "old", String(n));
  if (gone) { if (there(target)) renameSync(target, old); return; }
  if (!there(next)) return;
  if (!file && there(target)) renameSync(target, old);
  mkdirSync(dirname(target), { recursive: true });
  renameSync(next, target);
}
function back(home, staging, { path, gone }, n) {
  const target = join(home, path), next = join(staging, "new", String(n)), old = join(staging, "old", String(n));
  if (!gone && !there(next) && there(target)) renameSync(target, next);
  if (there(old)) renameSync(old, target);
}
const parents = (home, rows) => new Set(rows.map(({ path }) => dirname(join(home, path))).filter(there));

/** Replaces `rows` in order → nothing. Each row: `{ path, file?, gone? }`, its new bytes at
 *  `<staging>/new/<its index>`. An error leaves every row as it was. */
export function swapRows(home, staging, rows) {
  mkdirSync(join(staging, "old"), { mode: 0o700 });
  rows.forEach(({ path, file }, n) => { if (file && there(join(home, path))) copyFileSync(join(home, path), join(staging, "old", String(n))); });
  syncTree(staging);
  writeFileAtomic(journalOf(home), `${JSON.stringify({ api: 1, staging: staging.slice(home.length + 1), rows })}\n`, { mode: 0o600 });
  syncFile(journalOf(home));
  syncDirectory(dirname(journalOf(home)));
  try { rows.forEach((row, n) => step(home, staging, row, n)); }
  catch (error) {
    for (let n = rows.length - 1; n >= 0; n--) back(home, staging, rows[n], n);
    end(home, staging, rows);
    throw error;
  }
  end(home, staging, rows);
}
function end(home, staging, rows) {
  for (const dir of parents(home, rows)) syncDirectory(dir);
  rmSync(journalOf(home), { force: true });
  rmSync(staging, { recursive: true, force: true });
}

/** Whether a swap began in the home and did not end: it runs now, or its process was killed in it. */
export const swapBegun = (home) => existsSync(journalOf(home));

/** Finishes a swap that a killed process left, and removes what a killed preparation left (never the one of
 *  a process that runs) → whether there was a swap to finish. */
export function finishSwap(home) {
  const live = join(home, LIVE_DIR);
  let journal = null;
  try { journal = JSON.parse(readFileSync(journalOf(home), "utf8")); } catch (e) { if (e.code !== "ENOENT") throw new Error(`${journalOf(home)} cannot be read (${e.message}): the home may hold parts of two versions; renew the agent with aweb refresh`); }
  if (journal) {
    const staging = join(home, journal.staging);
    journal.rows.forEach((row, n) => step(home, staging, row, n));
    end(home, staging, journal.rows);
  }
  if (existsSync(live)) for (const name of readdirSync(live)) if (STAGING.test(name) && !runs(Number(STAGING.exec(name)[1]))) rmSync(join(live, name), { recursive: true, force: true });
  return journal !== null;
}

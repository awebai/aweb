/** The removal of a retired home, so that it cannot leave a home that no retire ends.
 *
 * A folder without its owner's write permission (a Go module cache, 0555) cannot be emptied, and a
 * removal that meets one stops half-way, after the retire hooks have undone what the home stood for
 * outside. So a retire looks at the folders before it does anything (foldersThatStay), gives the ones
 * that are its own user's that permission right before it removes them (openFolders), and removes last
 * what a next retire reads (removeHome). When a removal fails all the same, a record beside
 * the home says which retire hooks are done, and the next retire does not run them again
 * (writeRemovalRecord). */
import { accessSync, closeSync, constants, fchmodSync, fstatSync, lstatSync, mkdirSync, openSync, readdirSync, rmSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { instancesRetirementRoot, readJsonOrUndefined } from "./session-receipt.mjs";
import { entriesAsBytes, joinBytes, pathBytes } from "./tree-copy.mjs";
import { writeThroughPrivateFile } from "./write-through-private-file.mjs";

const isOwn = (stat) => typeof process.geteuid !== "function" || stat.uid === process.geteuid();
/** The system's error for a write into the folder `dir` by this user, or null when it allows one. */
export const writeRefused = (dir) => { try { accessSync(dir, constants.W_OK); return null; } catch (e) { return e; } };

/** Each real folder of the tree at `path` that holds something, before what is in it →
 *  `{ dir, stat }`, `dir` as bytes. No symbolic link is followed. `rootOnly` gives the tree's own
 *  folder alone; the paths in `without` are left out, with what is in them. */
function* foldersOf({ path, rootOnly = false, without = [] }) {
  const left = without.map(pathBytes);
  const pending = [pathBytes(path)];
  while (pending.length) {
    const dir = pending.pop();
    if (left.some((other) => other.equals(dir))) continue;
    const stat = lstatSync(dir, { throwIfNoEntry: false });
    if (!stat?.isDirectory()) continue;
    const below = entriesAsBytes(dir);
    if (below.length || rootOnly) yield { dir, stat };
    if (!rootOnly) for (const entry of below) if (entry.isDirectory()) pending.push(joinBytes(dir, entry.name));
  }
}

/** The folders of `trees` (foldersOf's) that this user could not empty, not even after openFolders →
 *  `[{ path, uid?, code? }]`: another user's (`uid`), or one the system refuses a write into whatever
 *  its mode says (`code`: a read-only file system, a folder marked immutable). Changes nothing. */
export function foldersThatStay(trees) {
  const staying = [];
  for (const tree of trees) {
    for (const { dir, stat } of foldersOf(tree)) {
      const refused = writeRefused(dir);
      if (!refused) continue;
      if (!isOwn(stat)) staying.push({ path: dir.toString(), uid: stat.uid });
      else if (refused.code !== "EACCES") staying.push({ path: dir.toString(), code: refused.code });
    }
  }
  return staying;
}

/** Give each folder of `trees` that this user owns and may not write into its owner's write permission,
 *  and change nothing else of it. The folder is opened without following a link, and it is the folder
 *  that was looked at that changes. One that cannot be changed throws the system's error. */
export function openFolders(trees) {
  for (const tree of trees) {
    for (const { dir, stat } of foldersOf(tree)) {
      if (!isOwn(stat) || !writeRefused(dir)) continue;
      const fd = openSync(dir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
      try {
        const now = fstatSync(fd);
        if (now.dev === stat.dev && now.ino === stat.ino && isOwn(now)) fchmodSync(fd, (now.mode & 0o7777) | constants.S_IWUSR);
      } finally { closeSync(fd); }
    }
  }
}

/** What the framework reads of a home to tell what it is: `.oats`, its record and its own marks. Without
 *  them a retire knows neither the home nor its hooks, and one whose session was stopped does not read as
 *  stopped, so it could be started again. */
const isRecord = (entry) => entry.name === ".oats" || (!entry.isDirectory() && (entry.name === "instance.json" || entry.name.startsWith(".oats-")));
/** Remove the home, what the framework reads of it last: a removal that stops half-way leaves a home
 *  that is still known, and still stopped. A `work/` that is a folder is emptied first and goes with the
 *  home: without it, or with another in its place, a directory home is refused by its next retire. */
export function removeHome(home) {
  const removed = (dir, names) => { for (const name of names) rmSync(join(dir, name), { recursive: true, force: true }); };
  if (lstatSync(home, { throwIfNoEntry: false })?.isDirectory()) {
    const others = readdirSync(home, { withFileTypes: true }).filter((entry) => !isRecord(entry));
    const isWork = (entry) => entry.name === "work" && entry.isDirectory();
    removed(home, others.filter((entry) => !isWork(entry)).map((entry) => entry.name));
    if (others.some(isWork)) removed(join(home, "work"), readdirSync(join(home, "work")));
    removed(home, [".oats"]);
  }
  rmSync(home, { recursive: true, force: true });
}

/** Where the retire of `home` says which hooks are done before it removes the home: beside the
 *  homes, with their claims. */
export const removalRecordPath = (home) => join(instancesRetirementRoot(dirname(home)), "removals", `${basename(home)}.json`);
/** Record that the retire hooks `retireHooks` (`[{ capability, meta? }]`) of the home made at `created`
 *  are done and that its removal begins. The shape is a retire claim's, and it is read by the same
 *  rules (core finishedRetireHooks). */
export function writeRemovalRecord(home, retireHooks, created) {
  const path = removalRecordPath(home);
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeThroughPrivateFile(path, `${path}.tmp-${process.pid}`, JSON.stringify({ action: "retire", retireHooks, retireHooksFor: created }, null, 2) + "\n", 0o600);
}
export const readRemovalRecord = (home) => readJsonOrUndefined(removalRecordPath(home)) ?? null;
/** The home is gone, or another command than a retire or a stop has taken it: its hooks may have
 *  something to undo again. */
export const dropRemovalRecord = (home) => rmSync(removalRecordPath(home), { force: true });

// The seat's public artifact directory and its durable writer (seat-binding r4 §5). The directory
// is the operator's own, a real directory (never a link), and writable by nobody else. Every file
// is written to a temporary name, synced, renamed into place, and its directory synced, before
// anything names it; the directory and its parent are synced on every run, because an earlier
// mkdir whose parent sync failed cannot be told from one that completed.
import { closeSync, fsyncSync, lstatSync, mkdirSync, openSync, renameSync, writeSync } from "node:fs";
import { dirname, join } from "node:path";

export class UnsafeArtifacts extends Error {}

function syncDir(dir) {
  const fd = openSync(dir, "r");
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

/** Make, or check, the artifact directory, and sync it and its parent. */
export function ensureArtifactDir(dir) {
  let st = null;
  try { st = lstatSync(dir); } catch (e) { if (e.code !== "ENOENT") throw e; }
  if (st === null) {
    mkdirSync(dir, { mode: 0o700 });
    st = lstatSync(dir);
  }
  if (st.isSymbolicLink() || !st.isDirectory()) throw new UnsafeArtifacts(`${dir} is not a real directory`);
  if (st.uid !== process.getuid()) throw new UnsafeArtifacts(`${dir} is not owned by this operator`);
  if ((st.mode & 0o077) !== 0) throw new UnsafeArtifacts(`${dir} is open to others (mode ${(st.mode & 0o777).toString(8)})`);
  syncDir(dir);
  syncDir(dirname(dir));
}

/** Write `bytes` as `dir/name`, durably, mode 0600. */
export function writeDurable(dir, name, bytes) {
  const final = join(dir, name);
  const tmp = join(dir, `.${name}.${process.pid}.tmp`);
  const fd = openSync(tmp, "wx", 0o600);
  try {
    writeSync(fd, bytes);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(tmp, final);
  syncDir(dir);
  return final;
}

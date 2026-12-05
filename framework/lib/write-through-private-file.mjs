/** The one writer of a file the kernel writes through a private file beside it (awebai/oats#1076).
 *  The rule, decided on awebai/oats#963: a private file is removed when its write or its rename
 *  fails, and the error answered is that failure's. A file system with no space makes the file and
 *  has no block for its bytes; nothing else would remove it, and each later attempt would leave one
 *  more. Dependency-free and synchronous, as every caller is.
 *
 *  What differs between callers stays theirs to give: the private file's name (`<path>.tmp-<pid>`
 *  for most, a nonce or a leading dot for some: two processes writing one path never share it),
 *  the bytes (each makes its own JSON), and the mode the private file is created with. A caller
 *  syncs only when it asks to (`durable`). A caller that needs more than this (an exclusive create
 *  through a link, a failed removal reported) keeps its own code. */
import { chmodSync, closeSync, fsyncSync, openSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

const fsyncPath = (path) => { const fd = openSync(path, "r"); try { fsyncSync(fd); } finally { closeSync(fd); } };
/** fsync a directory: what makes an entry renamed into it survive the death of the host. */
export function syncDirectory(path) { fsyncPath(path); }
/** fsync a file's bytes: what makes the bytes a later rename publishes survive the death of the
 *  host. */
export function syncFile(path) { fsyncPath(path); }

/** Write `bytes` to `privatePath`, created with `mode` when one is given (as writeFileSync applies
 *  it: on creation, less the umask; with `exact`, that mode whatever the umask), and rename it over
 *  `path`. When the write or the rename fails, the private file is removed and that failure's error
 *  is thrown; a failure of the removal itself is not answered.
 *  `durable`: the private file is fsynced before the rename and `path`'s directory after it, and
 *  the write is done only once both have succeeded. A failed sync throws its error with `sync`
 *  ("file" or "directory") and `renamed`: a failed file sync leaves `path` as it was; after a
 *  failed directory sync `path` holds the new bytes, and whether its entry outlives a crash of the
 *  host is unknown. */
export function writeThroughPrivateFile(path, privatePath, bytes, mode, { exact = false, durable = false } = {}) {
  let renamed = false;
  try {
    if (durable) {
      const fd = openSync(privatePath, "w", mode ?? 0o666);
      try {
        writeFileSync(fd, bytes);
        try { fsyncSync(fd); } catch (e) { throw Object.assign(e, { sync: "file" }); }
      } finally { closeSync(fd); }
    } else writeFileSync(privatePath, bytes, mode !== undefined ? { mode } : undefined);
    if (exact) chmodSync(privatePath, mode);
    renameSync(privatePath, path);
    renamed = true;
    if (durable) { try { syncDirectory(dirname(path)); } catch (e) { throw Object.assign(e, { sync: "directory" }); } }
  } catch (e) {
    if (!renamed) { try { rmSync(privatePath, { force: true }); } catch { /* the first error is the one answered */ } }
    throw Object.assign(e, durable ? { renamed } : {});
  }
}

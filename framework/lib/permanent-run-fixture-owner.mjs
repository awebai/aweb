// Disposable pair only. An owner invokes spawn or retire with its private
// selection file already open. Only the permanent native calls receive it.
import { fstatSync } from "node:fs";
import { isFrameworkPair } from "./framework-pair.mjs";

export function permanentFixtureOwnerFD() {
  if (!isFrameworkPair()) return null;
  try {
    const file = fstatSync(3);
    if (file.isFile() && file.uid === process.getuid() && (file.mode & 0o077) === 0 &&
        file.size > 0 && file.size <= 1024 * 1024) return 3;
  } catch {
    // A normal or unsupported invocation supplies no owner.
  }
  return null;
}

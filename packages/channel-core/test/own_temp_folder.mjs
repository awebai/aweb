import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Every folder that a run's tests make is under one of its own, which goes
// when the run is over. Set before the workers start, so they inherit it.
export default function ownTempFolder() {
  const before = process.env.TMPDIR;
  const own = mkdtempSync(join(realpathSync(tmpdir()), "aw-tests-"));
  process.env.TMPDIR = own;
  return () => {
    if (before === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = before;
    rmSync(own, { recursive: true, force: true });
  };
}

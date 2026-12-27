/** Which pi an executable is, and the oldest that agents run in. A leaf: the kernel's check before a launch and
 *  the tests with a real pi (packages/pi/test/real-pi.mjs) read one rule. */
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { compareSemver } from "./semver.mjs";

/** The oldest that the tests with a real pi pass with. */
export const OLDEST_PI = "0.85.1";
export const PI_PACKAGE = "@earendil-works/pi-coding-agent";
/** pi's package, and the name that it had before. */
const NAMES = new Set([PI_PACKAGE, "@mariozechner/pi-coding-agent"]);

/** The pi package that the file at `path` is part of, `{ root, name, version }`, or null: also when it cannot be
 *  told (a wrapper, a stand-in). Nothing is run. */
export function piPackageOf(path) {
  try {
    for (let root = dirname(realpathSync(path)); root !== dirname(root); root = dirname(root)) {
      const manifest = join(root, "package.json");
      if (!existsSync(manifest)) continue;
      const { name, version } = JSON.parse(readFileSync(manifest, "utf8"));
      if (NAMES.has(name)) return /^\d+\.\d+\.\d+/.test(version) ? { root, name, version } : null;
    }
  } catch { /* what it is cannot be told */ }
  return null;
}
/** Whether `version` is older than `oldest`, a release: a pre-release of it is. */
export function olderThan(version, oldest) {
  const order = compareSemver(version, oldest);
  return order < 0 || (order === 0 && /^\d+\.\d+\.\d+-/.test(version));
}
/** The pi package at `path` when it is too old to run an agent, else null. */
export function tooOldPi(path) {
  const pi = piPackageOf(path);
  return pi && olderThan(pi.version, OLDEST_PI) ? pi : null;
}

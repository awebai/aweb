/** Version ranges: the semver-ish parser and matcher behind a capability's `compatibility.oats`, a
 *  soul's package floors and the catalog. A leaf with no kernel imports beyond errors.mjs, so the
 *  manifest contract (lib/capability-contract.mjs) can read a range too; lib/resolve.mjs re-exports
 *  parseVersion, compareVersions and satisfiesRange from here. */
import { oatsError } from "./errors.mjs";

/** oatsError with `details` readable as both e.provenance and e.details, as lib/resolve.mjs raises them. */
function fail(code, message, details) {
  const e = oatsError(code, message, details);
  if (details !== undefined) e.details = details;
  return e;
}
const show = (v) => JSON.stringify(v);

/* ───────────────────────────── semver-ish ranges ──────────────────────── */

const VERSION_RE = /^v?(\d+)(?:\.(\d+|x|X|\*))?(?:\.(\d+|x|X|\*))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

/** "v2.1.3-rc.1+build" → { major, minor, patch, prerelease: ["rc", 1] } | null. */
export function parseVersion(text) {
  const m = typeof text === "string" && VERSION_RE.exec(text.trim());
  if (!m) return null;
  const num = (s) => (s === undefined || /^[xX*]$/.test(s) ? 0 : Number(s));
  return {
    major: Number(m[1]), minor: num(m[2]), patch: num(m[3]),
    prerelease: m[4] ? m[4].split(".").map((p) => (/^\d+$/.test(p) ? Number(p) : p)) : [],
  };
}
/** Two parsed versions (parseVersion) in semver order: negative, zero or positive. */
export function compareVersions(a, b) {
  for (const k of ["major", "minor", "patch"]) if (a[k] !== b[k]) return a[k] < b[k] ? -1 : 1;
  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;   // a release outranks any prerelease of the same triple
  if (b.prerelease.length === 0) return -1;
  const n = Math.max(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < n; i++) {
    const x = a.prerelease[i], y = b.prerelease[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x === y) continue;
    if (typeof x === "number" && typeof y === "number") return x < y ? -1 : 1;
    if (typeof x === "number") return -1;    // numeric identifiers rank below alphanumeric ones
    if (typeof y === "number") return 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

const COMPARATOR_RE = /^(>=|<=|>|<|=|\^|~)?(.+)$/;
/** One comparator → [{ op, version }] (a partial or ^/~ form expands to a lower and upper bound). */
function expandComparator(token) {
  if (token === "*" || token === "" || /^[xX]$/.test(token)) return [];
  const m = COMPARATOR_RE.exec(token);
  if (!m) return null;
  const op = m[1] || "";
  const raw = m[2];
  const parts = VERSION_RE.exec(raw.replace(/^v/, ""));
  if (!parts) return null;
  const v = parseVersion(raw);
  const hasMinor = parts[2] !== undefined && !/^[xX*]$/.test(parts[2]);
  const hasPatch = parts[3] !== undefined && !/^[xX*]$/.test(parts[3]);
  const bump = (major, minor, patch) => ({ major, minor, patch, prerelease: [] });
  const lower = { op: ">=", version: v };
  if (op === "^") {
    const upper = v.major > 0 || !hasMinor ? bump(v.major + 1, 0, 0) : v.minor > 0 || !hasPatch ? bump(0, v.minor + 1, 0) : bump(0, 0, v.patch + 1);
    return [lower, { op: "<", version: upper }];
  }
  if (op === "~") return [lower, { op: "<", version: hasMinor ? bump(v.major, v.minor + 1, 0) : bump(v.major + 1, 0, 0) }];
  if (op === "" || op === "=") {
    if (hasMinor && hasPatch) return [{ op: "=", version: v }];
    return [lower, { op: "<", version: hasMinor ? bump(v.major, v.minor + 1, 0) : bump(v.major + 1, 0, 0) }];
  }
  if (!hasMinor || !hasPatch) {
    // >=1.2 → >=1.2.0 ; <1.2 → <1.2.0 ; >1.2 → >=1.3.0 ; <=1.2 → <1.3.0
    const next = hasMinor ? bump(v.major, v.minor + 1, 0) : bump(v.major + 1, 0, 0);
    if (op === ">") return [{ op: ">=", version: next }];
    if (op === "<=") return [{ op: "<", version: next }];
  }
  return [{ op, version: v }];
}
const OPS = {
  ">=": (c) => c >= 0, ">": (c) => c > 0, "<=": (c) => c <= 0, "<": (c) => c < 0, "=": (c) => c === 0,
};

/**
 * Does `version` satisfy `range`? Supports `>=`, `>`, `<=`, `<`, `=`, `^`, `~`, exact, partial
 * (`1.2`), `*`, whitespace-AND and `||`-OR. No dependency. Throws E_COMPATIBILITY { why: "range" }
 * for an unparseable range and { why: "version" } for an unparseable version.
 */
export function satisfiesRange(version, range) {
  const v = parseVersion(version);
  if (!v) throw fail("E_COMPATIBILITY", `cannot compare ${show(version)}: not a version`, { why: "version", version, range });
  if (typeof range !== "string") throw fail("E_COMPATIBILITY", `not a version range: ${show(range)}`, { why: "range", range });
  const alternatives = range.split("||").map((alt) => alt.trim());
  for (const alt of alternatives) {
    const tokens = alt.length ? alt.split(/\s+/) : [""];
    const comparators = [];
    for (const token of tokens) {
      const expanded = expandComparator(token);
      if (expanded === null) throw fail("E_COMPATIBILITY", `not a version range: ${show(range)} (at ${show(token)})`, { why: "range", range, token });
      comparators.push(...expanded);
    }
    if (comparators.every((c) => OPS[c.op](compareVersions(v, c.version)))) return true;
  }
  return false;
}

/** The least version greater than `v` (a parsed version): the next patch's first prerelease, or for
 *  a prerelease, the same prerelease with one more identifier. */
function successor(v) {
  return v.prerelease.length ? { ...v, prerelease: [...v.prerelease, 0] } : { major: v.major, minor: v.minor, patch: v.patch + 1, prerelease: [0] };
}
/** The least version there is: 0.0.0-0. */
const LEAST_VERSION = Object.freeze({ major: 0, minor: 0, patch: 0, prerelease: Object.freeze([0]) });

/**
 * Does `range` admit any version below `floor`? True when one of its `||` alternatives is satisfied
 * by some version lower than `floor`: its least admitted version (the greatest of its lower bounds,
 * or 0.0.0-0 with none) satisfies its upper bounds and is below the floor. What a manifest field that
 * only a kernel from `floor` on enforces is checked by: a range that lets an older kernel load the
 * manifest would let it run unchecked. Throws E_COMPATIBILITY { why: "range" } for an unparseable
 * range or floor, as satisfiesRange does.
 */
export function rangeAdmitsBelow(range, floor) {
  const limit = parseVersion(floor);
  if (!limit) throw fail("E_COMPATIBILITY", `cannot compare ${show(floor)}: not a version`, { why: "version", version: floor, range });
  if (typeof range !== "string") throw fail("E_COMPATIBILITY", `not a version range: ${show(range)}`, { why: "range", range });
  for (const alt of range.split("||").map((a) => a.trim())) {
    const comparators = [];
    for (const token of alt.length ? alt.split(/\s+/) : [""]) {
      const expanded = expandComparator(token);
      if (expanded === null) throw fail("E_COMPATIBILITY", `not a version range: ${show(range)} (at ${show(token)})`, { why: "range", range, token });
      comparators.push(...expanded);
    }
    let least = LEAST_VERSION;
    for (const c of comparators) {
      const bound = c.op === ">" ? successor(c.version) : c.op === ">=" || c.op === "=" ? c.version : null;
      if (bound && compareVersions(bound, least) > 0) least = bound;
    }
    if (compareVersions(least, limit) < 0 && comparators.every((c) => OPS[c.op](compareVersions(least, c.version)))) return true;
  }
  return false;
}

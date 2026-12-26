/** lib/org-machine.mjs — where an organisation's automations run: which declared machine this host is
 *  (aweb-local.yaml, Appendix D) and which repository the organisation's directory is. A leaf of
 *  lib/org-automations.mjs, so that lib/automations.mjs places an automation without loading what reads the
 *  applied definition (lib/seat-settings.mjs, through the native client). */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { parseConfigData } from "./config-data.mjs";
import { ORG_FILE } from "./deployment-path.mjs";
import { gitRead } from "./instance-git.mjs";

/** The machine's own file, beside the organisation's (Appendix D). */
export const MACHINE_FILE = "aweb-local.yaml";
/** The origin kind of an organisation's automation (lib/automations.mjs placementOf). */
export const ORGANISATION = "organisation";
const MACHINE_KEYS = ["organization", "machine"];
const MACHINE_RE = /^([a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?)\/([a-z0-9][a-z0-9_-]{0,127})$/;
const isMap = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/** This directory's repository, as its origin remote is configured (before any url.insteadOf rewrite, which
 *  says how to reach it, not which it is): `{ key, ref }`; null for a repository that has no origin; and
 *  undefined where that cannot be said: an origin this cannot name, no repository, a read that failed. */
export function originOf(dir, { parseRepoRef }) {
  const url = gitRead(dir, ["config", "--get", "remote.origin.url"]);
  if (!url.ok) {
    // No origin: a repository whose configuration is read, and names none.
    const names = gitRead(dir, ["config", "--list", "--name-only"]);
    const unset = names.ok && !names.out.split("\n").includes("remote.origin.url") && gitRead(dir, ["rev-parse", "--git-dir"]).ok;
    return unset ? null : undefined;
  }
  try { const { key } = parseRepoRef(url.out.trim()); return { key, ref: `git:${key}` }; } catch { return undefined; }
}

/** Which declared machine this host is, from `<dir>/aweb-local.yaml`, read for its two keys and nothing else.
 *  `origin` is the organisation directory's repository (originOf): the file's `organization:` must name it.
 *  A directory with no origin, kept on this machine alone, has none to name, and its file may leave the key out.
 *  → `{ machine: "<team>/<machine>" }` | `{ machine: null, reason }`, the reason in words for a person. */
export function machineOf(dir, { origin, parseRepoRef }) {
  const path = join(dir, MACHINE_FILE);
  let bytes;
  try { bytes = readFileSync(path); }
  catch (e) {
    if (e?.code === "ENOENT") return { machine: null, reason: `this machine has no ${MACHINE_FILE} beside ${ORG_FILE}, so it runs none of the organisation's automations; to run them here, write machine: <team>/<machine> in it` };
    return { machine: null, reason: `${path} cannot be read (${e?.code || e?.message})` };
  }
  let doc;
  try { doc = parseConfigData(bytes, { origin: { kind: "machine", path } }).value; }
  catch (e) { return { machine: null, reason: `${path} is not YAML: ${e.message}` }; }
  if (!isMap(doc)) return { machine: null, reason: `${path} is a mapping with organization: and machine:` };
  const other = Object.keys(doc).filter((k) => !MACHINE_KEYS.includes(k));
  if (other.length) return { machine: null, reason: `${path} has ${other.join(", ")}, which this version of aweb does not read; it reads only organization: and machine:` };
  if (typeof doc.machine !== "string" || !MACHINE_RE.test(doc.machine)) return { machine: null, reason: `${path}: machine: names this machine as <team>/<machine>, a machine the organisation's file declares` };
  if (origin === null && !Object.hasOwn(doc, "organization")) return { machine: doc.machine };
  let named = null;
  try { named = typeof doc.organization === "string" ? parseRepoRef(doc.organization.includes(":") ? doc.organization : `git:${doc.organization}`).key : null; } catch { named = null; }
  if (!named) return { machine: null, reason: `${path}: organization: names the repository that holds ${ORG_FILE}, such as github.com/acme/org` };
  if (!origin || named !== origin.key) return { machine: null, reason: `${path} names organization ${named}, but this directory's origin is ${origin?.key ?? "not a repository"}` };
  return { machine: doc.machine };
}

/** Whether the organisation's directory `dir` says it is no declared machine: its aweb-local.yaml is gone, or
 *  is a mapping without `machine:`. A file that cannot be read or parsed, or a machine: that is malformed, says
 *  nothing either way (machineOf gives its reason), so the timer keeps the directory until it is fixed. */
export function namesNoMachine(dir) {
  let bytes;
  try { bytes = readFileSync(join(dir, MACHINE_FILE)); }
  catch (e) { return e?.code === "ENOENT"; }
  let doc;
  try { doc = parseConfigData(bytes, { origin: { kind: "machine", path: join(dir, MACHINE_FILE) } }).value; }
  catch { return false; }
  return isMap(doc) && !Object.hasOwn(doc, "machine");
}

/**
 * lib/resolve.mjs — from a soul to an immutable resolution (module contract §3).
 *
 * Contract: docs/design/2026-09-23-workspace-module-contracts.md §3.
 * Decision: https://github.com/awebai/oats-knowledge/blob/main/knowledge/nodes/oats-maintainer/decisions/workspace-model-v2.md (6, 12, 14, 16, 19–21).
 *
 * `resolveSoul(discovery, soulEntry, options)` turns a discovered soul into the
 * exact set of modules an instance will be built from: which capability comes
 * from where (a confirmed member at its latest commit, or a locked package at
 * its pinned commit), which module fills each core-capability slot, the merged
 * provider payload per capability, the composed skill set, the injects, and a
 * `revision` that changes whenever any of that changes.
 *
 * Resolution is a handshake check plus a lookup — never a search:
 *   - `from: here`      → the soul's own repo.
 *   - `from: <repo>`    → a CONFIRMED member (E_NOT_A_MEMBER) that lists the capability under
 *                         capabilities/<name>/oats.json (E_CAPABILITY_MISSING); a private capability
 *                         is usable only from its own repo (E_CAPABILITY_PRIVATE). It NEVER looks
 *                         inside the repo's oats-package/ (non-collapse rule): a name that exists only
 *                         there fails with details.hint "provided by package <id>; use from: package".
 *   - `from: package`   → the lock's packageProviding(name) (E_PACKAGE_MISSING). There is no approval
 *                         gate: declaring the package in `packages:` is the trust decision (human
 *                         decision 2026-09-24). It NEVER looks at member capabilities, even when the
 *                         package's repo is a member.
 *
 * Composition order (soul wins; `off` removes):
 *   workspace.defaults.{knowledge,messaging,tasks} (slot defaults; a soul `none` drops them)
 *   ⊕ workspace.defaults.capabilities ⊕ soul.capabilities. (Team labels compose nothing: 0.30 removed
 *   defaults.byTeam, so a soul's composition is the same for every person and machine.)
 *
 * Slot `none` (contract §3, post-0.25.0 rule): a soul's `<slot>: none` EMPTIES the slot — it drops the
 * workspace's `defaults.<slot>` AND any capability of that layer the workspace defaults contributed
 * (`defaults.capabilities`). A layer-bearing capability the SOUL ITSELF declares
 * next to `none` is contradictory and stays E_SLOT_CONFLICT { reason: "none" } (spell `<cap>: off` to
 * remove a default explicitly; drop the soul's own line to fill the slot).
 *
 * Package modules are read at the locked commit, and the lock must describe that tree: the capability
 * list `<path>/oats-package.json` declares there must equal the entry's `capabilities`, else
 * E_PACKAGE_INTEGRITY { why: "capabilities", listed, locked }.
 *
 * Revision (decision 14 + preview): `declRevision` fingerprints the declarations (soul identity, modules
 * with their commits/versions/manifests, slots, skills, injects); `payloadRevision` fingerprints the merged
 * provider payloads; `revision` = hash(declRevision, payloadRevision) so a spawn decision still binds to
 * everything, while a preview can say WHAT changed since the previous instance (declarations | payload | both).
 *
 * Payloads (decision 14), later wins on scalars/arrays, objects deep-merge:
 *   manifest defaults ⊕ workspace.<slot> (messaging and tasks slots only: WORKSPACE_PAYLOAD_SLOTS)
 *   ⊕ soul.<slot> ⊕ local.settings[cap] ⊕ spawn.providers[cap]
 * A manifest settings key marked hostOnly comes only from local.settings[cap]; one marked committedOnly
 * never comes from local.settings[cap] or spawn.providers[cap] (#1719).
 *
 * This module shells out to nothing. Remote access is injected (`remote`, default
 * lib/remote.mjs; `remoteOptions` threaded into every call). `resolveSoul` is
 * `async` because member skill trees and package capability manifests are read
 * over the remote; everything else is pure and exported for direct testing.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { posix } from "node:path";
import { oatsError as baseOatsError } from "./errors.mjs";
import { compareVersions, parseVersion, satisfiesRange } from "./version-range.mjs";
import { CORE_ALIAS_FRAMEWORK_SINCE, CORE_CAPABILITY, OLD_CORE_CAPABILITY, composesNoBriefing, isCoreCapability, noWorkBriefingWarning, workBriefingOf } from "./work-briefing.mjs";
import * as defaultRemote from "./remote.mjs";
import { BY_TEAM_REMOVED, chosenTeam, reportRows, soulTeams, teamKeyOf, teamModel } from "./teams.mjs";
import { bindRemote, packageProviding, readPackageManifests, validateLock } from "./packages.mjs";
import { APPROVED_HOOKS, settingValueProblems } from "./capability-contract.mjs";
import { memberRowByKey } from "./workspace.mjs";
import { currentRepoKey, sameRepo } from "./repo-moves.mjs";

export { compareVersions, parseVersion, satisfiesRange };

export const RESOLUTION_API = 1;
export const SLOTS = Object.freeze(["knowledge", "messaging", "tasks"]);
/** The slots whose payload oats-workspace.yaml may carry at its root (`messaging:`, `tasks:` since #1719). */
const WORKSPACE_PAYLOAD_SLOTS = Object.freeze(["messaging", "tasks"]);
const CONTRACT_DOC = "docs/design/2026-09-23-workspace-module-contracts.md";

/* ───────────────────────────── helpers ────────────────────────────────── */

/** oatsError with `details` readable as both e.provenance (today) and e.details (the contract). */
function fail(code, message, details) {
  const e = baseOatsError(code, message, details);
  if (details !== undefined) e.details = details;
  return e;
}
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const show = (v) => JSON.stringify(v);
const byCodepoint = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const short = (oid) => String(oid || "").slice(0, 12);

/** Keys a payload may never carry: `__proto__` as an own key (yaml/JSON produce it) would set the
 * prototype of the merged object — a value invisible to JSON/canonicalJson (so the recorded payload
 * and the revision look clean) yet visible to every in-process property read. Refused, never skipped. */
const POISON_KEYS = new Set(["__proto__", "constructor", "prototype"]);
function assertPayloadKeys(value, path) {
  if (Array.isArray(value)) { value.forEach((v, i) => assertPayloadKeys(v, `${path}/${i}`)); return; }
  if (!isObject(value)) return;
  for (const k of Object.keys(value)) {
    if (POISON_KEYS.has(k)) throw fail("E_WORKSPACE_SCHEMA", `provider payload key ${show(k)} at ${path || "/"} is refused (it would poison the merged payload's prototype)`, { path: `${path}/${k}`, key: k, reason: "poison-key" });
    assertPayloadKeys(value[k], `${path}/${k}`);
  }
}

/** Deep-merge provider payloads: plain objects merge recursively; arrays and scalars — later wins.
 * Payload keys `__proto__` / `constructor` / `prototype` (at any depth) → E_WORKSPACE_SCHEMA. */
export function mergePayload(...layers) {
  let out = {};
  for (const layer of layers) {
    if (layer === undefined || layer === null) continue;
    if (!isObject(layer)) throw new TypeError(`a provider payload must be an object, got ${typeof layer}`);
    assertPayloadKeys(layer, "");
    out = mergeInto(out, layer);
  }
  return out;
}
function mergeInto(base, over) {
  const out = { ...base };
  for (const [k, v] of Object.entries(over)) {
    if (v === undefined) continue;
    if (POISON_KEYS.has(k)) throw fail("E_WORKSPACE_SCHEMA", `provider payload key ${show(k)} is refused`, { key: k, reason: "poison-key" });
    out[k] = isObject(v) && isObject(out[k]) ? mergeInto(out[k], v) : clone(v);
  }
  return out;
}
const clone = (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));

/** A manifest's declared setting defaults (`settings.<key>.default`) as a payload layer: the
 *  intrinsic field fallbacks, merged BELOW every workspace, soul, host and spawn layer. */
export function manifestDefaultsPayload(manifest) {
  const out = {};
  if (!isObject(manifest?.settings)) return out;
  for (const [key, declaration] of Object.entries(manifest.settings)) {
    if (isObject(declaration) && Object.hasOwn(declaration, "default") && declaration.default !== undefined) out[key] = clone(declaration.default);
  }
  return out;
}

/** Where each leaf of a merged payload came from: JSON pointer → the origin of the LAST layer that
 *  set it, under mergePayload's rules (objects merge recursively; arrays and scalars replace, taking
 *  every leaf below them with them). `layers` is [{ payload, origin }] in merge order. */
export function payloadOrigins(layers) {
  const origins = {};
  const escape = (k) => String(k).replace(/~/g, "~0").replace(/\//g, "~1");
  const dropBelow = (pointer) => { for (const p of Object.keys(origins)) if (p === pointer || p.startsWith(`${pointer}/`)) delete origins[p]; };
  const walk = (value, pointer, origin, mergedBefore) => {
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) continue;
      const at = `${pointer}/${escape(k)}`;
      if (isObject(v) && isObject(mergedBefore?.[k])) { delete origins[at]; walk(v, at, origin, mergedBefore[k]); }
      else if (isObject(v) && Object.keys(v).length) { dropBelow(at); walk(v, at, origin, null); }
      else { dropBelow(at); origins[at] = origin; }
    }
  };
  let merged = {};
  for (const { payload, origin } of layers) {
    if (!isObject(payload)) continue;
    walk(payload, "", origin, merged);
    merged = mergeInto(merged, payload);
  }
  return origins;
}

/** `byTeam` was removed in 0.30 (team model v2): in any payload layer — the workspace's messaging, a soul's
 * slot payload, local.settings[cap], spawn.providers[cap] — it would reach the provider verbatim as a dead
 * key; refused at the layer's top level with E_WORKSPACE_SCHEMA reason "removed-key" and the path named. */
const REMOVED_KEY = "byTeam";
function assertNoReservedKey(value, path) {
  if (isObject(value) && Object.hasOwn(value, REMOVED_KEY)) {
    throw fail("E_WORKSPACE_SCHEMA", `${path}/${REMOVED_KEY}: ${BY_TEAM_REMOVED}`, { path: `${path}/${REMOVED_KEY}`, key: REMOVED_KEY, reason: "removed-key" });
  }
}

/** Settings keys a manifest marks `hostOnly: true` (decision 27, K1″). */
export function hostOnlyKeys(manifest) {
  const out = new Set();
  const decl = isObject(manifest?.settings) ? manifest.settings : {};
  for (const [key, spec] of Object.entries(decl)) if (isObject(spec) && spec.hostOnly === true) out.add(key);
  return out;
}
/** Refuse a hostOnly key in a committed or per-spawn payload layer: only oats-local.yaml `settings.<cap>` may carry it. */
function assertNoHostOnlyKey(value, path, hostOnly, capability) {
  if (!hostOnly.size || !isObject(value)) return;
  for (const key of hostOnly) {
    if (Object.hasOwn(value, key)) {
      throw fail("E_WORKSPACE_SCHEMA", `${path}/${key}: ${show(key)} is a host-only setting of ${capability} (its manifest marks it hostOnly) — it may appear only in the deployment's oats-local.yaml under settings.${capability}, never in a committed workspace or soul file or a --provider flag (decision 27)`, { path: `${path}/${key}`, key, capability, reason: "host-only-key" });
    }
  }
}

/** Settings keys a manifest marks `committedOnly: true` (#1719): the mirror of hostOnly. */
export function committedOnlyKeys(manifest) {
  const out = new Set();
  const decl = isObject(manifest?.settings) ? manifest.settings : {};
  for (const [key, spec] of Object.entries(decl)) if (isObject(spec) && spec.committedOnly === true) out.add(key);
  return out;
}
/** The checks the resolver makes of oats-local.yaml's `settings.<capability>` payload before it merges it: no
 *  removed key, and no key the manifest marks committedOnly. One function for the resolver (resolveSoul) and
 *  for the command that writes that payload (`oats settings set`, lib/settings-set.mjs), so that a value the
 *  command accepts is one a spawn accepts. `layer` is the capability's own (its manifest's). */
export function assertHostSettings(payload, { capability, layer, manifest }) {
  const path = `/settings/${capability}`;
  assertNoReservedKey(payload, path);
  assertNoCommittedOnlyKey(payload, { path, layer: "host", at: `oats-local.yaml#/settings/${capability}`, committedOnly: committedOnlyKeys(manifest), capability, capabilityLayer: layer });
}
/** Refuse a value outside the manifest's `settings.<key>.values` in `payload`, where it was set (`atOf(key)`,
 *  or null): a conditional `requires` row reads it, so a typo would silently skip every such row. The
 *  resolver's check of a merged payload, and `oats settings set`'s of the one it writes. */
export function assertSettingValues(manifest, payload, { capability, atOf = () => null }) {
  for (const { key, value, values } of settingValueProblems(manifest, payload)) {
    const at = atOf(key);
    throw fail("E_WORKSPACE_SCHEMA", `${capability}: setting ${show(key)} is ${show(value)}, not one of ${values.map(show).join(", ")}${at ? ` (set at ${at})` : ""}`, { capability, key, value, values, at, reason: "setting-value" });
  }
}
/** Where a committedOnly key of a capability with this layer may be set: the committed payload layers the
 *  resolver merges for it (`at` strings, as payloadOrigins names them), and the words for the refusal. */
function committedOnlyHomes(layer, key) {
  if (WORKSPACE_PAYLOAD_SLOTS.includes(layer)) {
    return { allowed: [`oats-workspace.yaml#/${layer}`, `soul.yaml#/${layer}`], where: `oats-workspace.yaml under ${layer}: or a soul's ${layer}: payload`, fix: `Set it in oats-workspace.yaml under ${layer}:, or remove it` };
  }
  if (layer) return { allowed: [`soul.yaml#/${layer}`], where: `a soul's ${layer}: payload`, fix: `Set it in the soul's ${layer}: payload, or remove it` };
  return { allowed: [`oats.json#/settings/${key.replace(/~/g, "~0").replace(/\//g, "~1")}/default`], where: "its manifest default (the capability has no layer, so no committed payload reaches it)", fix: "Remove it" };
}
/** Refuse a committedOnly key in the host or spawn layer: only committed, reviewed files may set it (#1719). */
function assertNoCommittedOnlyKey(value, { path, layer, at, committedOnly, capability, capabilityLayer }) {
  if (!committedOnly.size || !isObject(value)) return;
  for (const key of committedOnly) {
    if (!Object.hasOwn(value, key)) continue;
    const homes = committedOnlyHomes(capabilityLayer, key);
    const setIn = layer === "host" ? `oats-local.yaml settings.${capability}` : `--provider ${capability}`;
    throw fail("E_WORKSPACE_SCHEMA", `${path}/${key}: ${show(key)} is a committed-only setting of ${capability} (its manifest marks it committedOnly): it was set in ${setIn}, and may be set only in a committed file — ${homes.where}. ${homes.fix} from ${setIn}`,
      { path: `${path}/${key}`, key, capability, reason: "committed-only-key", layer, at, allowed: homes.allowed });
  }
}

/** Canonical JSON: object keys sorted (recursively), arrays in order, no whitespace. */
export function canonicalJson(value) {
  if (value === undefined) return "null";
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  return `{${Object.keys(value).sort(byCodepoint).map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

/** revision = sha256(canonical JSON)[0:24] — the fingerprint a spawn decision embeds. */
export function revisionOf(body) {
  return createHash("sha256").update(canonicalJson(body)).digest("hex").slice(0, 24);
}

function deepFreeze(value) {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const v of Object.values(value)) deepFreeze(v);
  }
  return value;
}

/** A repo ref lib/remote.mjs can open for a canonical key ("<host>/<path>" | "local/<abs>"). */
export function refForKey(key) {
  if (typeof key !== "string" || !key) throw fail("E_REPO_REF", `not a repo key: ${show(key)}`, { key });
  return key.startsWith("local/") ? key.slice("local/".length) : `git:${key}`;
}

function remoteOf({ remote, remoteOptions } = {}) {
  const r = remote ?? defaultRemote;
  for (const name of ["parseRepoRef", "readRemoteFile", "listRemoteTree"]) {
    if (typeof r?.[name] !== "function") throw new TypeError(`remote must provide ${name}() (module contract §1)`);
  }
  return bindRemote(r, remoteOptions);
}

/** The running kernel's version: a capability's `compatibility.oats` range is checked against it. */
export const KERNEL_VERSION = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version;

/** A capability manifest's own kernel range (`compatibility.oats`) against `kernel`:
 *  `{ ok, range, kernel }`; `range: null` (always ok) when the manifest declares none. Throws
 *  E_CAPABILITY_INCOMPATIBLE { why: "range" } for a range that is not a version range. */
export function kernelCompatibility(manifest, kernel = KERNEL_VERSION) {
  const range = isObject(manifest?.compatibility) && Object.hasOwn(manifest.compatibility, "oats") ? manifest.compatibility.oats : null;
  if (range === null) return { ok: true, range: null, kernel };
  try { return { ok: satisfiesRange(kernel, range), range, kernel }; }
  catch (e) {
    if (e?.code !== "E_COMPATIBILITY") throw e;
    throw fail("E_CAPABILITY_INCOMPATIBLE", `${manifest?.capability ?? "capability"}: compatibility.oats ${show(range)} is not a version range`, { capability: manifest?.capability ?? null, range, kernel, why: "range" });
  }
}

/* ───────────────────────────── composition ────────────────────────────── */

const choiceOf = (value, path, via) => {
  if (value === "off") return "off";
  if (isObject(value) && typeof value.from === "string" && value.from) {
    // `here` has a referent only in a soul (its own repo); a workspace default would mean a different repo per soul.
    if (value.from === "here" && via !== "soul") throw fail("E_WORKSPACE_SCHEMA", `${path}/from: "here" is only meaningful in a soul; a workspace default names a repo key or package`, { path: `${path}/from`, value: value.from });
    return { from: value.from };
  }
  throw fail("E_WORKSPACE_SCHEMA", `${path} must be { from: <location> } or "off", got ${show(value)}`, { path, value });
};

/**
 * The ordered capability map of a soul BEFORE any lookup:
 *   slot defaults (dropped where the soul says `none`) ⊕ defaults.capabilities ⊕ soul.capabilities
 * → [{ name, from, via }] sorted by name; `off` removes the entry from every lower layer.
 * `via` is one of "defaults.<slot>" | "defaults.capabilities" | "soul".
 * `offs` (optional, feature desktop-facts): receives what the soul turned off — { name, reason: "off",
 * overrides } for each capability its own `off` removed from a lower layer, and { name, reason: "slot-none",
 * slot, overrides: "workspace" } for a slot default its `<slot>: none` dropped (`overrides`: fromOfVia vocabulary).
 */
export function composeCapabilities(workspace, soulDefinition, { offs = null } = {}) {
  const map = new Map();
  const apply = (entries, via, path) => {
    for (const [name, value] of Object.entries(entries || {})) {
      const choice = choiceOf(value, `${path}/${name}`, via);
      if (choice === "off" && via === "soul" && offs && map.has(name)) offs.push({ name, reason: "off", overrides: fromOfVia(map.get(name).via) });
      if (choice === "off") map.delete(name);
      else map.set(name, { name, from: choice.from, via });
    }
  };
  const defaults = isObject(workspace?.defaults) ? workspace.defaults : {};
  for (const slot of SLOTS) {
    const d = defaults[slot];
    if (soulDefinition?.[slot] === "none" && offs && isObject(d)) for (const name of Object.keys(d)) offs.push({ name, reason: "slot-none", slot, overrides: "workspace" });
    if (soulDefinition?.[slot] === "none" || d === "none" || !isObject(d)) continue;
    const names = Object.keys(d);
    if (names.length > 1) throw fail("E_WORKSPACE_SCHEMA", `defaults.${slot} names ${names.length} capabilities; a slot default names at most one`, { path: `/defaults/${slot}`, names });
    apply(d, `defaults.${slot}`, `/defaults/${slot}`);
  }
  apply(defaults.capabilities, "defaults.capabilities", "/defaults/capabilities");
  apply(soulDefinition?.capabilities, "soul", "/capabilities");
  return [...map.values()].sort((a, b) => byCodepoint(a.name, b.name));
}

/**
 * The order a soul's capability instructions take in its composed AGENTS.md: the capabilities the soul
 * lists, in its `capabilities:` order, then the workspace defaults it does not list, in the order the
 * workspace's `defaults:` lists them (slot defaults and `defaults.capabilities` entries as they appear in
 * the file). Each capability sits where the entry that composed it (its `via`) lists it, so a soul entry
 * that re-lists a default sits at the soul's position. A name made only of digits comes first in its map
 * (JavaScript orders integer-like keys first): a documented quirk. `declared` is composeCapabilities' output,
 * over the same workspace and soul definition. → [name], every declared name once.
 */
export function instructionOrder(workspace, soulDefinition, declared) {
  const viaOf = new Map(declared.map((d) => [d.name, d.via]));
  const order = [];
  const take = (entries, via) => {
    for (const name of Object.keys(isObject(entries) ? entries : {})) if (viaOf.get(name) === via && !order.includes(name)) order.push(name);
  };
  take(soulDefinition?.capabilities, "soul");
  const defaults = isObject(workspace?.defaults) ? workspace.defaults : {};
  for (const key of Object.keys(defaults)) {
    if (key === "capabilities") take(defaults.capabilities, "defaults.capabilities");
    else if (SLOTS.includes(key)) take(defaults[key], `defaults.${key}`);
  }
  return order;
}

/* ───────────────────────────── lookups ────────────────────────────────── */

/** A discovery's member row by key (the first with that key; lib/workspace.mjs memberRowByKey). */
const memberRow = (discovery, repoKey) => memberRowByKey(discovery?.members, repoKey);

/** The ref the workspace lists a member under (keeps the operator's spelling: ssh vs https); else from the key.
 *  The key → first listed ref index is built once per members array and parseRepoRef. A moved repository's
 *  two spellings find one ref (lib/repo-moves.mjs), and the ref goes to Git as the workspace wrote it. */
const memberRefIndex = new WeakMap();
export function memberRef(discovery, remote, repoKey) {
  const members = discovery?.workspace?.members;
  if (Array.isArray(members)) {
    let byParser = memberRefIndex.get(members);
    if (!byParser) memberRefIndex.set(members, byParser = new Map());
    let index = byParser.get(remote.parseRepoRef);
    if (!index) {
      index = new Map();
      for (const ref of members) {
        try { const key = currentRepoKey(remote.parseRepoRef(ref).key); if (!index.has(key)) index.set(key, ref); } catch { /* validated upstream */ }
      }
      byParser.set(remote.parseRepoRef, index);
    }
    if (index.has(currentRepoKey(repoKey))) return index.get(currentRepoKey(repoKey));
  }
  return refForKey(repoKey);
}

/** Resolve `from: <repo>` (or `here`) against member capabilities only — the non-collapse rule. */
function lookupMember(discovery, soul, name, from, via, lock) {
  const repoKey = from === "here" ? soul.repoKey : from;
  const row = memberRow(discovery, repoKey);
  const where = { capability: name, from, repoKey, soul: soul.name, via };
  const standaloneOwn = discovery?.standalone === true && sameRepo(repoKey, soul.repoKey) && row !== null;
  if (!row) {
    const ws = discovery?.key ? ` ${discovery.key}` : "";
    throw fail("E_NOT_A_MEMBER", `${name}: ${from === "here" ? `here (${repoKey})` : repoKey} is not a member of the workspace${ws} — a capability comes from a confirmed member or from a package`, { ...where, reason: "not-listed" });
  }
  if (!row.confirmed && !standaloneOwn) {
    throw fail("E_NOT_A_MEMBER", `${name}: ${repoKey} is listed but not confirmed (${row.reason || "unconfirmed"}${row.detail ? `: ${row.detail}` : ""})`, { ...where, reason: row.reason || "unconfirmed", detail: row.detail });
  }
  const cap = (row.capabilities || []).find((c) => c.name === name) || null;
  if (!cap) {
    const details = { ...where, commit: row.commit };
    // Discovery found the manifest but refused it (lib/capability-contract.mjs): say that, not "missing".
    const refused = (discovery?.problems || []).filter((p) => sameRepo(p.repoKey, repoKey) && typeof p.path === "string" && p.path.startsWith(`capabilities/${name}/oats.json#`));
    if (refused.length) throw fail("E_WORKSPACE_SCHEMA", `${name}: ${repoKey}@${short(row.commit)} declares it, but its manifest is refused: ${refused.map((p) => `${p.path}: ${p.message}`).join("; ")}`, { ...details, problems: refused, reason: "manifest-contract" });
    // The name may live in a package tier: say so, but never resolve it from here (decision 19).
    const providing = safePackageProviding(lock, name);
    let hint = null;
    if (providing) hint = `provided by package ${providing.id}; use from: package`;
    else if (row.publishes?.package) hint = `${repoKey} publishes package ${row.publishes.package}; a capability under oats-package/ is package-tier — pin the package in packages: and use from: package`;
    throw fail("E_CAPABILITY_MISSING", `${name}: ${repoKey}@${short(row.commit)} has no capabilities/${name}/oats.json${hint ? ` (${hint})` : ""}`, hint ? { ...details, hint } : details);
  }
  if (cap.private && !sameRepo(cap.repoKey, soul.repoKey)) {
    throw fail("E_CAPABILITY_PRIVATE", `${name}: ${repoKey} marks it private; it is usable only by souls of ${repoKey} (this soul lives in ${soul.repoKey})`, { ...where, owner: repoKey, soulRepo: soul.repoKey });
  }
  return { row, cap };
}
function safePackageProviding(lock, name) {
  if (!isObject(lock)) return null;
  try { return packageProviding(lock, name); } catch { return null; }
}

/** Resolve `from: package` through the lock only — never through member capabilities.
 *  Declaring a package in the workspace's packages: is the trust decision (human
 *  decision 2026-09-24), so a workspace view admits only a locked package the
 *  workspace STILL declares: a package removed from packages: but left in a stale
 *  lock (no `oats sync` since) is refused, never materialized. `declared` is null
 *  for a standalone view — its lock holds only what a standalone sync wrote. */
function lookupPackage(lock, name, via, soul, declared) {
  const where = { capability: name, from: "package", soul: soul.name, via };
  if (!isObject(lock) || !isObject(lock.packages)) throw fail("E_PACKAGE_MISSING", `${name}: from: package needs the workspace lock (oats-lock.json v3) — run \`oats sync\``, { ...where, reason: "no-lock" });
  const providing = packageProviding(lock, name);
  // The core under its new id names the release that first provides it (docs/design/2026-12-07-aweb-core-id.md,
  // section 4): a lock of an older framework package provides only oats.core.
  if (!providing && name === CORE_CAPABILITY) throw fail("E_PACKAGE_MISSING", `${name}: no locked package provides it — oats.framework provides it from ${CORE_ALIAS_FRAMEWORK_SINCE}: pin oats.framework ${CORE_ALIAS_FRAMEWORK_SINCE} or later in the workspace's packages: and run \`oats sync\``, { ...where, locked: Object.keys(lock.packages).sort(), package: "oats.framework", since: CORE_ALIAS_FRAMEWORK_SINCE });
  if (!providing) throw fail("E_PACKAGE_MISSING", `${name}: no locked package provides it — add the package to packages: and run \`oats sync\``, { ...where, locked: Object.keys(lock.packages).sort() });
  if (declared && !Object.hasOwn(declared, providing.id)) throw fail("E_PACKAGE_MISSING", `${name}: the lock's package ${providing.id} is no longer declared in the workspace's packages: — run \`oats sync\` (or declare it again)`, { ...where, id: providing.id, reason: "undeclared" });
  return providing;
}

/** `from: here` in a package soul: the capability must be one its OWN locked package provides. */
function ownPackageEntry(lock, name, via, soul, id) {
  const where = { capability: name, from: "here", soul: soul.name, via, package: id };
  const entry = isObject(lock?.packages) ? lock.packages[id] : null;
  if (!isObject(entry)) throw fail("E_PACKAGE_MISSING", `${name}: from: here in package soul ${id}/${soul.name} needs ${id} in the lock — run \`oats sync\``, { ...where, reason: "no-lock" });
  if (!entry.capabilities.includes(name)) throw fail("E_CAPABILITY_MISSING", `${name}: from: here in package soul ${id}/${soul.name}, but package ${id} v${entry.version} provides [${entry.capabilities.join(", ")}]`, { ...where, version: entry.version, listed: [...entry.capabilities] });
  return { id, entry };
}

/** The repo ref a locked package is read from: the lock's recorded url, else the catalog's url for catalog ids, else the key for git refs. */
export function packageRef(id, entry, catalog, remote) {
  const cat = isObject(catalog) ? (isObject(catalog.packages) && !("url" in catalog.packages) ? catalog.packages : catalog) : {};
  if (entry.source === `catalog:${id}`) {
    if (typeof entry.url === "string" && entry.url) return entry.url;
    const c = cat[id];
    if (isObject(c) && typeof c.url === "string") return c.url;
    throw fail("E_PACKAGE_MISSING", `${id}: locked from the catalog, but neither the lock (url) nor a catalog entry says which repo to read it from — run \`oats sync\` (lock v3 records url) or pass { catalog } to resolveSoul`, { id, source: entry.source, reason: "no-catalog" });
  }
  const m = /^git:(.+)@([^@]+)$/.exec(entry.source);
  if (!m) throw fail("E_LOCK_SCHEMA", `${id}: lock source ${show(entry.source)} is neither catalog:<id> nor git:<key>@<ref>`, { id, source: entry.source });
  const key = m[1];
  const ref = refForKey(key);
  remote.parseRepoRef(ref); // E_REPO_REF for a smuggled key
  return ref;
}

/* ───────────────────────────── skills ─────────────────────────────────── */

const SAFE_REL = (rel) => typeof rel === "string" && rel && !posix.isAbsolute(rel) && !/^[\\/]/.test(rel) && !/\0/.test(rel) && !rel.split(/[\\/]/).some((p) => p === "..");

/** Normalize a manifest-declared relative path ("./skills/x/" → "skills/x"); null when unsafe. */
export function declaredPath(rel) {
  if (!SAFE_REL(rel)) return null;
  const n = posix.normalize(rel).replace(/\/+$/, "");
  return n === "." || n === "" || n.startsWith("../") ? null : n;
}

/** A relative path no listing of a checkout can hold: absolute, empty, a `.`/`..`/`.git` (any case) or empty
 *  component, a trailing slash, a backslash or a NUL. */
export function unsafeRelPath(path) {
  if (typeof path !== "string" || path === "" || path.startsWith("/") || path.endsWith("/") || /[\\\0]/.test(path)) return true;
  return path.split("/").some((c) => c === "" || c === "." || c === ".." || c.toLowerCase() === ".git");
}

/** A manifest-declared path as the module install reads it (lib/materialize.mjs modulePath: a backslash is a
 *  separator, `./` and trailing slashes dropped), and only when the result is a safe POSIX path (unsafeRelPath);
 *  else null. What `oats capabilities show` reports for an inject or a skill. */
export function manifestFilePath(rel) {
  const declared = declaredPath(rel);
  if (!declared) return null;
  const n = posix.normalize(declared.replace(/\\/g, "/")).replace(/^(?:\.\/)+/, "").replace(/\/+$/, "");
  return unsafeRelPath(n) ? null : n;
}

/**
 * Skills declared by a manifest: each `skills[]` entry is a directory under the capability that either
 * IS a skill (holds SKILL.md) or holds skill directories (<entry>/<skill>/SKILL.md) — the same reading
 * the 0.24 kernel applied. `listing` is a listRemoteTree()-shaped array RELATIVE TO THE ENTRY.
 * → [{ name, path }] with path relative to the capability directory.
 */
export function skillsInListing(declared, listing) {
  const out = [];
  const blobs = new Set((listing || []).filter((e) => e.type === "blob").map((e) => e.path));
  if (blobs.has("SKILL.md")) return [{ name: posix.basename(declared), path: declared }];
  for (const p of [...blobs].sort(byCodepoint)) {
    const m = /^([^/]+)\/SKILL\.md$/.exec(p);
    if (m) out.push({ name: m[1], path: posix.join(declared, m[1]) });
  }
  return out;
}

/** Enumerate the skills of one module over the remote (or a discovery-provided listing). */
async function enumerateSkills({ remote, ref, commit, dir, manifest, listing, moduleName, missing }) {
  const declaredList = Array.isArray(manifest.skills) ? manifest.skills : [];
  const skills = [];
  for (const raw of declaredList) {
    const declared = declaredPath(raw);
    if (!declared) throw missing(raw, "unsafe", `declares skills entry ${show(raw)}, which is not a relative path inside the capability`);
    let entries;
    if (Array.isArray(listing)) {
      // Discovery already listed the capability directory (relative to it): project onto this entry.
      entries = listing.filter((e) => e.path === declared || e.path.startsWith(`${declared}/`)).map((e) => ({ ...e, path: e.path === declared ? "" : e.path.slice(declared.length + 1) })).filter((e) => e.path);
    } else {
      // A listing at a commit never changes: the parsed cache keeps it (lib/remote.mjs memoAtCommit).
      const at = posix.join(dir, declared);
      const list = () => remote.listRemoteTree(ref, commit, at, { depth: 2 });
      entries = typeof remote.memoAtCommit === "function" ? await remote.memoAtCommit(ref, commit, `list\0${at}\0${2}`, list) : await list();
    }
    const found = skillsInListing(declared, entries);
    if (found.length === 0) throw missing(raw, "skill-missing", `declares skills entry ${show(raw)} but no SKILL.md is there (neither ${declared}/SKILL.md nor ${declared}/*/SKILL.md)`);
    for (const s of found) skills.push({ module: moduleName, name: s.name, path: s.path });
  }
  return skills;
}

/** What a capability provides, by name (feature desktop-facts): its skills (enumerated exactly as a spawn
 *  would), commands and hooks (the events this kernel runs: an unknown one never runs here). `skills` is
 *  null when its declared skills cannot be listed (a spawn of it would refuse; the listing does not). */
export async function capabilityProvides({ ref, commit, dir, manifest, remote: injected, remoteOptions }) {
  const keys = (o) => (isObject(o) ? Object.keys(o).sort(byCodepoint) : []);
  const { skills } = await capabilitySkills({ ref, commit, dir, manifest, remote: injected, remoteOptions });
  return { skills: skills && skills.map((s) => s.name), commands: keys(manifest.commands), hooks: keys(manifest.hooks).filter((event) => APPROVED_HOOKS.has(event)) };
}

/** A capability's skills as a spawn enumerates them (enumerateSkills), sorted by name in codepoint order:
 *  → { skills: [{ name, path }] (path relative to the capability directory), problem: null }, or
 *  { skills: null, problem } when the declared skills cannot be enumerated — `problem` the oats error a spawn
 *  would meet (`missingCode`: E_CAPABILITY_MISSING for a member, E_PACKAGE_MANIFEST for a package), or a skill
 *  path that is not safe (manifestFilePath). Paths are as the install reads them. The one reading of
 *  `manifest.skills` behind `oats capabilities` (capabilityProvides) and `oats capabilities show`. */
export async function capabilitySkills({ ref, commit, dir, manifest, remote: injected, remoteOptions, missingCode = "E_CAPABILITY_MISSING" }) {
  const remote = remoteOf({ remote: injected, remoteOptions });
  const missing = (raw, why, text) => fail(missingCode, `${manifest.capability} ${text}`, { capability: manifest.capability, skill: raw, why });
  try {
    const skills = [];
    for (const { name, path } of await enumerateSkills({ remote, ref, commit, dir, manifest, moduleName: manifest.capability, missing })) {
      // A skill path is reported as the install reads it, and only when it is a safe POSIX path (a `.git`
      // directory the remote serves is one a spawn's fetch refuses).
      const safe = manifestFilePath(path);
      if (!safe) throw missing(path, "unsafe", `declares skill ${show(name)} at ${show(path)}, which is not a safe path inside the capability`);
      skills.push({ name, path: safe });
    }
    return { skills: skills.sort((a, b) => byCodepoint(a.name, b.name)), problem: null };
  } catch (e) { if (typeof e?.code === "string" && e.code.startsWith("E_")) return { skills: null, problem: e }; throw e; }
}

/** The capability manifests of a locked package, read at its locked commit (feature desktop-facts). */
export async function lockedPackageCapabilities(id, entry, { catalog = null, remote: injected, remoteOptions } = {}) {
  const remote = remoteOf({ remote: injected, remoteOptions });
  const ref = packageRef(id, entry, catalog, remote);
  const { capabilities } = await readPackageManifests(remote, ref, entry.commit, entry.path, { id, version: entry.version, commit: entry.commit });
  return { ref, capabilities };
}

/** The lock must describe the tree it names: the capability list a package's manifests declare at the locked
 *  commit (`capabilities`, readPackageManifests) must equal the lock entry's, and must hold `name`, else
 *  E_PACKAGE_INTEGRITY. → that capability { name, dir, manifest }. Spawn's check (resolveSoul), shared with
 *  `oats capabilities show`. */
export function lockedCapability(name, id, entry, capabilities, details = { capability: name, id, version: entry.version, commit: entry.commit, path: entry.path }) {
  const listed = capabilities.map((c) => c.name).sort(), locked = [...entry.capabilities].sort(); // validateLock guarantees the array
  if (listed.length !== locked.length || listed.some((c, i) => c !== locked[i])) {
    throw fail("E_PACKAGE_INTEGRITY", `${name}: the lock says package ${id} v${entry.version} provides [${locked.join(", ")}], but ${entry.path}/oats-package.json at ${short(entry.commit)} declares [${listed.join(", ")}]`, { ...details, why: "capabilities", listed, locked });
  }
  const cap = capabilities.find((c) => c.name === name);
  if (!cap) throw fail("E_PACKAGE_INTEGRITY", `${name}: the lock says package ${id} v${entry.version} provides it, but ${entry.path}/oats-package.json at ${short(entry.commit)} does not`, { ...details, listed: capabilities.map((c) => c.name) });
  return cap;
}

/* ───────────────────────────── resolveSoul ────────────────────────────── */

/**
 * From a discovered soul to an immutable Resolution.
 *
 * discovery: discoverWorkspace(...) output (or standaloneRepo(...) output — from:here only).
 * soulEntry: one of discovery.members[].souls[] or discovery.external[].soul
 *            ({ name, path, repoKey, commit, team, private, definition }).
 * options:   { local, lock, spawn = { providers? }, catalog, remote, remoteOptions }
 *            `catalog` (package-catalog.json shape) tells which repo a `catalog:<id>` lock entry is read from.
 *
 * → Resolution { resolutionApi: 1, soul, modules[], slots, payloads, payloadOrigins, skills[], injects[], instructionOrder[], revision } — deep-frozen.
 * Extra fields beyond the contract (recorded for materialize): module.dir (capability dir, repo-relative)
 * and from.repoKey on package modules.
 */
/**
 * One capability choice of a soul, looked up as startup resolution looks it up (resolveSoul): `from: package`, and
 * `from: here` in a package soul, through the lock and the package's manifests at its locked commit; any other
 * `from` (`here`, a repo key) among the discovery's confirmed members only. Nothing is composed, and no slot,
 * layer, skill or inject is judged: those stay with resolveSoul.
 * → what a resolved module's `from` says: { kind: "member", repoKey, commit } |
 * { kind: "package", package, version, commit, integrity, repoKey }; a choice that does not resolve throws
 * startup's own error (E_NOT_A_MEMBER, E_CAPABILITY_MISSING, E_CAPABILITY_PRIVATE, E_WORKSPACE_SCHEMA,
 * E_PACKAGE_MISSING, E_PACKAGE_INTEGRITY, E_PACKAGE_MANIFEST, …) with its message and details.
 */
export async function resolveCapabilityChoice(discovery, soulEntry, { name, from, via }, { lock = null, catalog = null, remote: injected, remoteOptions } = {}) {
  const soul = { name: soulEntry.name, repoKey: soulEntry.repoKey, commit: soulEntry.commit ?? null, path: soulEntry.path ?? null };
  const remote = remoteOf({ remote: injected, remoteOptions });
  // The core's former id is looked up as startup reads it: aweb.core where the source it selects provides it.
  const standalone = discovery?.standalone === true, workspace = isObject(discovery?.workspace) ? discovery.workspace : null;
  const declaredPackages = standalone ? null : (isObject(workspace?.packages) ? workspace.packages : {});
  const looked = name === OLD_CORE_CAPABILITY && coreChoiceSelectsNew({ discovery, soulEntry, soul, lock, declaredPackages }, { from }, via) ? CORE_CAPABILITY : name;
  const found = await lookupChoice(discovery, soulEntry, soul, { name: looked, from, via }, { lock, catalog, remote });
  if (found.kind === "member") return { kind: "member", repoKey: found.cap.repoKey, commit: found.cap.commit ?? found.row.commit };
  const { id, entry, ref } = found;
  return { kind: "package", package: id, version: entry.version, commit: entry.commit, integrity: entry.integrity, repoKey: remote.parseRepoRef(ref).key };
}
/** startup's lookup of one choice → the member's discovery row and capability, or the package's lock entry, ref
 *  and capability; the module's ref and repo key are taken by the caller (resolveSoul does so only for a module
 *  it keeps, after a slot `none` has dropped a default). */
async function lookupChoice(discovery, soulEntry, soul, { name, from, via }, { lock, catalog, remote }) {
  const workspace = isObject(discovery?.workspace) ? discovery.workspace : null;
  const ownPackage = from === "here" && typeof soulEntry.package === "string";
  if (from === "package" || ownPackage) {
    // `from: here` in a package soul is its own package, at the locked commit (§2.2).
    const { id, entry } = ownPackage
      ? ownPackageEntry(lock, name, via, soul, soulEntry.package)
      : lookupPackage(lock, name, via, soul, discovery?.standalone === true ? null : (isObject(workspace?.packages) ? workspace.packages : {}));
    const ref = packageRef(id, entry, catalog, remote);
    const details = { capability: name, id, version: entry.version, commit: entry.commit, path: entry.path };
    const { capabilities } = await readPackageManifests(remote, ref, entry.commit, entry.path, details);
    const cap = lockedCapability(name, id, entry, capabilities, details);
    return { kind: "package", id, entry, ref, details, cap };
  }
  const { row, cap } = lookupMember(discovery, soul, name, from, via, lock);
  return { kind: "member", row, cap };
}

/**
 * The core at declaration (docs/design/2026-12-07-aweb-core-id.md, sections 1 and 2): one entry across its two
 * ids, `aweb.core` and its former id `oats.core`, read before anything is looked up or composed. What it
 * reads is the lock and discovery, never a remote.
 * - The alias: a declaration of `oats.core` is read as `aweb.core` when the source that declaration selects
 *   provides `aweb.core`: the locked package its `from: package` (or a package soul's `from: here`) names, by
 *   that lock entry's `capabilities`, or the member it names. Another source that advertises `aweb.core` never
 *   redirects it; a source that provides only `oats.core` resolves `oats.core` as named, with no warning.
 * - One core across the levels: the soul's declaration of either id, `off` included, replaces the workspace
 *   default's core of either id, keeping its own source and id (the default is put under the soul's id, so
 *   composeCapabilities replaces it as it replaces any name). A soul's `oats.core: off` over a default read as
 *   `aweb.core` is read as `aweb.core: off`.
 * - Each file whose `oats.core` is read as `aweb.core` warns `capability-renamed`, once.
 * - Both ids in one file (the soul's, the workspace defaults, oats-local.yaml's settings, --provider) keep
 *   `aweb.core` alone here, so the resolution holds one core, and `conflict` names the first such file. The
 *   composition check refuses it (assertComposable: E_CAPABILITY_ALIAS_CONFLICT); resolveSoul never does, since
 *   a home's start resolves its soul too (homeSandboxSource).
 * - Settings keyed by the other id (oats-local.yaml, --provider) follow the effective core.
 * - Standalone, the kernel's own default `aweb.core` is read as `oats.core` when the lock's package provides
 *   only that (a standalone lock of a framework before CORE_ALIAS_FRAMEWORK_SINCE).
 * → { workspace, definition, local, spawn, warnings, conflict, spelling }: the caller's objects where nothing changed,
 *   copies where something did; never the caller's objects changed.
 */
function aliasCoreDeclarations({ discovery, soulEntry, soul, workspace, definition, local, spawn, lock }) {
  const OLD = OLD_CORE_CAPABILITY, NEW = CORE_CAPABILITY;
  const standalone = discovery?.standalone === true;
  const soulFile = `${soulEntry.path ?? `souls/${soulEntry.name}`}/soul.yaml`;
  const warnings = [];
  const warn = (file) => { if (!warnings.some((w) => w.file === file)) warnings.push({ code: "capability-renamed", file, message: `${file} names ${OLD}, which is now ${NEW}; rename it there` }); };
  let conflict = null;
  const has = (map, name) => isObject(map) && Object.hasOwn(map, name);
  const both = (map, file) => { const b = has(map, OLD) && has(map, NEW); if (b) conflict ??= { file }; return b; };
  const coreOf = (map) => (has(map, NEW) ? NEW : has(map, OLD) ? OLD : null);
  const renamed = (map, from, to) => Object.fromEntries(Object.entries(map).map(([k, v]) => [k === from ? to : k, v]));
  const without = (map, name) => Object.fromEntries(Object.entries(map).filter(([k]) => k !== name));
  const declaredPackages = standalone ? null : (isObject(workspace?.packages) ? workspace.packages : {});
  /** How many locked packages list `name` among their capabilities (0 with no lock). */
  const locks = (name) => (isObject(lock?.packages) ? Object.values(lock.packages).filter((e) => isObject(e) && Array.isArray(e.capabilities) && e.capabilities.includes(name)).length : 0);
  const selectsNew = (choice, via) => coreChoiceSelectsNew({ discovery, soulEntry, soul, lock, declaredPackages }, choice, via);

  // The workspace defaults' core.
  const wsIn = isObject(workspace?.defaults?.capabilities) ? workspace.defaults.capabilities : null;
  let wsCaps = wsIn;
  if (both(wsCaps, "oats-workspace.yaml")) wsCaps = without(wsCaps, OLD);
  else if (has(wsCaps, OLD) && selectsNew(wsCaps[OLD], "defaults.capabilities")) { wsCaps = renamed(wsCaps, OLD, NEW); warn("oats-workspace.yaml"); }
  const wsCore = coreOf(wsCaps);

  // The soul's core. Standalone, its capabilities are what the soul file keeps plus the kernel's default
  // (lib/workspace.mjs standaloneRepo), and the file's own are its definition's.
  const soulIn = isObject(definition?.capabilities) ? definition.capabilities : null;
  const fileCaps = isObject(soulEntry.definition?.capabilities) ? soulEntry.definition.capabilities : null;
  let soulCaps = soulIn;
  if (both(fileCaps, soulFile)) soulCaps = without(soulCaps, OLD);
  else if (has(soulCaps, OLD)) {
    const choice = soulCaps[OLD];
    // `off` names no source: it removes the inherited core, so it is read as that core's id.
    if (choice === "off" ? wsCore === NEW : selectsNew(choice, "soul")) {
      soulCaps = renamed(soulCaps, OLD, NEW);
      if (has(fileCaps, OLD)) warn(soulFile);
    }
  } else if (standalone && has(soulCaps, NEW) && !has(fileCaps, NEW) && locks(NEW) === 0 && safePackageProviding(lock, OLD)) {
    // Only where no locked package lists aweb.core at all: two that do are the lookup's own ambiguity, refused.
    soulCaps = renamed(soulCaps, NEW, OLD);
  } else if (standalone && fileCaps?.[OLD] === "off" && locks(NEW) > 0) {
    // Standalone, the inherited core is the kernel's default, aweb.core where the lock provides it, and the
    // projection keeps no `off` (lib/workspace.mjs standaloneRepo): the file's `oats.core: off` turns that off.
    warn(soulFile);
  }
  const soulCore = coreOf(soulCaps);

  // One core across the levels.
  if (soulCore && wsCore && soulCore !== wsCore) wsCaps = renamed(wsCaps, wsCore, soulCore);

  // The effective core (null when the soul turns it off, or none is declared). Settings keyed by the other id
  // follow it; a file with both keeps the effective one's, and is the conflict.
  const effective = soulCore ? (soulCaps[soulCore] === "off" ? null : soulCore) : wsCore;
  // The id each file spelled a followed key with, for its settings' provenance: { <effective id>: <as written> }.
  const spelling = { host: {}, spawn: {} };
  const follow = (map, file, layer) => {
    if (!isObject(map)) return map;
    // Both ids in one file are the conflict whether or not the soul composes the core.
    // With the core off, neither key names a module: both go, and composing refuses the conflict.
    if (both(map, file)) return effective ? without(map, effective === NEW ? OLD : NEW) : without(without(map, OLD), NEW);
    if (!effective) return map;
    const other = effective === NEW ? OLD : NEW;
    if (!has(map, other)) return map;
    if (effective === NEW) warn(file);
    spelling[layer][effective] = other;
    return renamed(map, other, effective);
  };
  const settingsIn = isObject(local?.settings) ? local.settings : null;
  const settings = follow(settingsIn, "oats-local.yaml", "host");
  const providersIn = isObject(spawn?.providers) ? spawn.providers : null;
  const providers = follow(providersIn, `--provider ${OLD}`, "spawn");
  return {
    workspace: wsCaps === wsIn ? workspace : { ...workspace, defaults: { ...workspace.defaults, capabilities: wsCaps } },
    definition: soulCaps === soulIn ? definition : { ...definition, capabilities: soulCaps },
    local: settings === settingsIn ? local : { ...local, settings },
    spawn: providers === providersIn ? spawn : { ...spawn, providers },
    warnings, conflict, spelling,
  };
}

/** Does the source an `oats.core` declaration selects provide `aweb.core`? (the alias, per selected source: the
 *  locked package its `from: package` names, by that lock entry's capabilities; a package soul's own package for its
 *  `from: here`; the member any other `from` names). Read from the lock and discovery alone. A declaration whose
 *  source does not resolve keeps its name, and resolution refuses it exactly as it would have. */
function coreChoiceSelectsNew({ discovery, soulEntry, soul, lock, declaredPackages }, choice, via) {
  if (!isObject(choice) || typeof choice.from !== "string") return false;
  try {
    // A package soul's `from: here` selects its own package, whichever ids it provides.
    if (choice.from === "here" && typeof soulEntry.package === "string") { ownPackageEntry(lock, CORE_CAPABILITY, via, soul, soulEntry.package); return true; }
    if (choice.from === "package") {
      const { entry } = lookupPackage(lock, OLD_CORE_CAPABILITY, via, soul, declaredPackages);
      return Array.isArray(entry?.capabilities) && entry.capabilities.includes(CORE_CAPABILITY);
    }
    lookupMember(discovery, soul, CORE_CAPABILITY, choice.from, via, lock);
    return true;
  } catch (e) {
    if (typeof e?.code === "string" && e.code.startsWith("E_")) return false;
    throw e;
  }
}

/** The `capability-renamed` warnings a soul's declarations give (aliasCoreDeclarations), read without resolving
 *  it: from the lock and discovery alone, never a remote. For `oats doctor`, which says them for every soul it
 *  can read; a resolution carries the same in its `warnings`. → [{ code, file, message }] */
export function coreRenameWarnings(discovery, soulEntry, { local = null, lock = null } = {}) {
  if (!isObject(soulEntry) || typeof soulEntry.name !== "string" || typeof soulEntry.repoKey !== "string") throw new TypeError("coreRenameWarnings: soulEntry must be a discovery SoulEntry");
  const definition = isObject(soulEntry.definition) ? soulEntry.definition : {};
  const standalone = discovery?.standalone === true;
  const soul = { name: soulEntry.name, repoKey: soulEntry.repoKey, commit: soulEntry.commit ?? null, path: soulEntry.path ?? null };
  return aliasCoreDeclarations({ discovery, soulEntry, soul, lock, local, spawn: {},
    workspace: standalone ? null : (isObject(discovery?.workspace) ? discovery.workspace : null),
    definition: standalone ? { ...definition, capabilities: soulEntry.capabilities ?? definition.capabilities } : definition }).warnings;
}

export async function resolveSoul(discovery, soulEntry, { local = null, lock = null, spawn = {}, catalog = null, remote: injected, remoteOptions, kernel = KERNEL_VERSION } = {}) {
  if (!isObject(soulEntry) || typeof soulEntry.name !== "string" || typeof soulEntry.repoKey !== "string") {
    throw new TypeError("resolveSoul: soulEntry must be a discovery SoulEntry { name, path, repoKey, commit, team, private, definition }");
  }
  if (!isObject(spawn)) throw new TypeError("resolveSoul: spawn must be an object");
  if (lock !== null && lock !== undefined) validateLock(lock); // E_LOCK_SCHEMA: a lock passed in memory meets the same bar as one read from disk
  const remote = remoteOf({ remote: injected, remoteOptions });
  const workspace = isObject(discovery?.workspace) ? discovery.workspace : null;
  assertSoulDiscovered(discovery, soulEntry);
  const definition = isObject(soulEntry.definition) ? soulEntry.definition : {};
  const soul = { name: soulEntry.name, repoKey: soulEntry.repoKey, commit: soulEntry.commit ?? null, path: soulEntry.path ?? null };
  // Team model 3: the soul's teams HERE (the workspace's teams, defaultTeam and souls:, and the local teams
  // it allows). An undeclared local default (E_TEAM_UNKNOWN) or local teams the workspace does not allow
  // (E_WORKSPACE_SCHEMA local-teams-closed) refuse the soul.
  // A start's chosen team (spawn.team, `oats spawn --team`) narrows them to that one team.
  const teamsModel = teamModel(discovery?.standalone === true ? null : workspace, local, { workspaceKey: discovery?.key ?? null });
  const offeredTeams = soulTeams(teamsModel, teamKeyOf(soulEntry));
  const teamChoice = typeof spawn.team === "string" ? spawn.team : null;
  const soulTeamsHere = teamChoice === null ? offeredTeams : chosenTeam(teamsModel, offeredTeams, teamChoice);

  // Standalone: the soul's own repo only, workspace defaults unknown (decision 10).
  // What the soul turned off (feature desktop-facts): its own `off` over a lower layer, and a `<slot>: none`
  // that dropped a workspace default below. Provenance, like slotsFrom.
  const offs = [];
  // The core's two ids, read at declaration (aliasCoreDeclarations): what the workspace and the soul name, as
  // read, and the settings that follow the effective core.
  const aliased = aliasCoreDeclarations({ discovery, soulEntry, soul, lock, local, spawn,
    workspace: discovery?.standalone === true ? null : workspace,
    definition: discovery?.standalone === true ? { ...definition, capabilities: soulEntry.capabilities ?? definition.capabilities } : definition });
  const composedWorkspace = aliased.workspace;
  const composedSoul = aliased.definition;
  local = aliased.local;
  spawn = aliased.spawn;
  const declared = composeCapabilities(composedWorkspace, composedSoul, { offs });
  const turnedOff = offs;

  const modules = [];
  const skills = [];
  const injects = [];
  // Slot `none` (L1 rule): a layer-bearing capability the WORKSPACE DEFAULTS contributed for a slot the soul
  // empties is dropped here, before any lookup — the soul asked for no <slot> and never named it. A layer
  // is known only from the manifest, so a member capability is peeked at in discovery and a package one at
  // its lock entry's manifest; a soul-declared one is never dropped (it is a conflict, judged below).
  const emptied = new Set(SLOTS.filter((slot) => definition[slot] === "none"));
  for (const { name, from, via } of declared) {
    let module;
    const found = await lookupChoice(discovery, soulEntry, soul, { name, from, via }, { lock, catalog, remote });
    if (found.kind === "package") {
      const { id, entry, ref, details, cap } = found;
      const layer = layerOf(cap.manifest);
      if (layer && emptied.has(layer) && via !== "soul") { turnedOff.push({ name, reason: "slot-none", slot: layer, overrides: fromOfVia(via) }); continue; }
      module = {
        name, from: { kind: "package", package: id, version: entry.version, commit: entry.commit, integrity: entry.integrity, repoKey: remote.parseRepoRef(ref).key },
        manifest: clone(cap.manifest), layer, private: cap.manifest.private === true, dir: cap.dir,
      };
      const missing = (raw, why, text) => fail("E_PACKAGE_MANIFEST", `${name} (package ${id} v${entry.version}) ${text}`, { ...details, skill: raw, why });
      skills.push(...await enumerateSkills({ remote, ref, commit: entry.commit, dir: cap.dir, manifest: cap.manifest, moduleName: name, missing }));
    } else {
      const { row, cap } = found;
      const layer = layerOf(cap.manifest);
      if (layer && emptied.has(layer) && via !== "soul") { turnedOff.push({ name, reason: "slot-none", slot: layer, overrides: fromOfVia(via) }); continue; }
      const ref = memberRef(discovery, remote, cap.repoKey);
      module = {
        name, from: { kind: "member", repoKey: cap.repoKey, commit: cap.commit ?? row.commit },
        manifest: clone(cap.manifest), layer, private: cap.private === true, dir: cap.path,
      };
      const missing = (raw, why, text) => fail("E_CAPABILITY_MISSING", `${name} (${cap.repoKey}@${short(module.from.commit)}) ${text}`, { capability: name, repoKey: cap.repoKey, commit: module.from.commit, skill: raw, why });
      skills.push(...await enumerateSkills({ remote, ref, commit: module.from.commit, dir: cap.path, manifest: cap.manifest, listing: cap.listing, moduleName: name, missing }));
    }
    if (typeof module.manifest.inject === "string" && module.manifest.inject) {
      const inject = declaredPath(module.manifest.inject);
      if (!inject) throw fail(module.from.kind === "package" ? "E_PACKAGE_MANIFEST" : "E_CAPABILITY_MISSING", `${name} declares inject ${show(module.manifest.inject)}, which is not a relative path inside the capability`, { capability: name, inject: module.manifest.inject, why: "unsafe" });
      injects.push({ module: name, path: inject });
    }
    // The work briefing's files are paths inside the capability, as `inject` is (the manifest contract
    // checks the shape; the module copy holds the files: lib/materialize.mjs).
    const briefing = isObject(module.manifest.workBriefing) ? module.manifest.workBriefing : null;
    for (const [key, rel] of briefing ? [["boundary", briefing.boundary], ...Object.entries(isObject(briefing.modes) ? briefing.modes : {}).map(([mode, p]) => [`modes.${mode}`, p])] : []) {
      if (!declaredPath(rel)) throw fail(module.from.kind === "package" ? "E_PACKAGE_MANIFEST" : "E_CAPABILITY_MISSING", `${name} declares workBriefing.${key} ${show(rel)}, which is not a relative path inside the capability`, { capability: name, workBriefing: key, path: rel ?? null, why: "unsafe" });
    }
    modules.push(module);
  }

  // Layers a capability needs (manifest `requiresLayers`; design record 2026-12-07, section 2), judged on
  // what the soul resolves (a soul's `none`, a team's or the workspace's default: whatever fills a slot). A
  // workspace default whose required slot is empty is left out, with a warning (the default seam). It runs
  // before the slots are settled, so a default that is left out never fills a slot or meets another
  // capability of its layer (E_SLOT_CONFLICT is judged on what is kept); a slot counts as filled while any
  // kept capability declares its layer. A default left out may have filled a slot another needs, so the
  // rule runs until nothing changes. Before the kernel-range check: a default left out is never composed.
  // A capability the soul names itself is never left out: it stays in the resolution, and composing the soul
  // refuses it (assertComposable: E_CAPABILITY_LAYER_MISSING), so an existing home of the soul still
  // resolves, and starts, with what it has. (A soul's `none` has already dropped every default of that
  // layer, above; one of the soul's own that remains is the contradiction the slots below refuse.)
  const warnings = [...aliased.warnings];
  const viaOf = new Map(declared.map((d) => [d.name, d.via]));
  const filled = (layer) => modules.some((m) => m.layer === layer);
  const lacksLayer = (m) => requiredLayersOf(m.manifest).find((l) => !filled(l));
  for (;;) {
    const omitted = modules.map((m) => ({ m, layer: lacksLayer(m) })).filter((x) => x.layer && viaOf.get(x.m.name) !== "soul");
    if (!omitted.length) break;
    for (const { m, layer } of omitted) {
      modules.splice(modules.indexOf(m), 1);
      for (let i = skills.length - 1; i >= 0; i--) if (skills[i].module === m.name) skills.splice(i, 1);
      for (let i = injects.length - 1; i >= 0; i--) if (injects[i].module === m.name) injects.splice(i, 1);
      warnings.push({ code: "threads-default-omitted", capability: m.name, layer, message: `${soul.name} has no ${layer} capability, so the workspace default ${m.name} is left out` });
    }
  }
  // What the soul names and lacks a layer for: composing refuses it first, with the layer to fill, so its
  // own kernel range (below) is not what a person is told, and a home's start is not refused by it.
  const layerless = new Set(modules.filter((m) => lacksLayer(m)).map((m) => m.name));

  // Slots: a resolved capability whose manifest has layer X fills slot X; two → conflict. A soul `none` has
  // already emptied the slot of every workspace-default contribution (above); what remains under `none` is
  // the soul's own contradiction → E_SLOT_CONFLICT { reason: "none" } — judged FIRST, so it is never reported
  // as a two-module clash.
  const slots = { knowledge: null, messaging: null, tasks: null };
  const slotsFrom = { knowledge: null, messaging: null, tasks: null };
  for (const m of modules) {
    const via = viaOf.get(m.name);
    const slotDefault = typeof via === "string" && via.startsWith("defaults.") && SLOTS.includes(via.slice("defaults.".length)) ? via.slice("defaults.".length) : null;
    // A slot default must fill THAT slot: its manifest's layer is the slot (contract §3 "else workspace default").
    if (slotDefault && m.layer !== slotDefault) {
      throw fail("E_SLOT_CONFLICT", `slot ${slotDefault}: defaults.${slotDefault} names ${m.name}, whose manifest declares layer ${m.layer ? show(m.layer) : "none"} — a slot default must be a ${slotDefault}-layer capability`, { slot: slotDefault, modules: [m.name], soul: soul.name, reason: "layer-mismatch", layer: m.layer });
    }
    if (!m.layer) continue;
    if (emptied.has(m.layer)) throw fail("E_SLOT_CONFLICT", `slot ${m.layer}: the soul says ${m.layer}: none but itself names ${m.name}, which declares layer ${m.layer} — drop one of the two (a workspace default of that layer would have been dropped by none; this one is the soul's own)`, { slot: m.layer, modules: [m.name], soul: soul.name, reason: "none", via });
    if (slots[m.layer]) throw fail("E_SLOT_CONFLICT", `slot ${m.layer}: both ${slots[m.layer]} and ${m.name} declare layer ${m.layer}; a soul fills each slot with at most one capability`, { slot: m.layer, modules: [slots[m.layer], m.name], soul: soul.name });
    slots[m.layer] = m.name;
    slotsFrom[m.layer] = fromOfVia(via);
  }

  // Duplicate skill names within the composed set (decision 16).
  const seenSkills = new Map();
  for (const s of skills) {
    if (seenSkills.has(s.name)) {
      const prior = seenSkills.get(s.name);
      throw fail("E_SKILL_DUPLICATE", `skill ${show(s.name)} is contributed by both ${prior.module} (${prior.path}) and ${s.module} (${s.path})`, { name: s.name, modules: [prior.module, s.module], paths: [prior.path, s.path], soul: soul.name });
    }
    seenSkills.set(s.name, s);
  }

  // Payloads (decision 14; addendum 5): manifest defaults ⊕ workspace.<slot> (messaging and tasks slots) ⊕ soul.<slot>
  // ⊕ local.settings[cap] ⊕ spawn.providers[cap], each leaf's origin kept in payloadOrigins.
  const settings = isObject(local?.settings) ? local.settings : {};
  const providers = isObject(spawn.providers) ? spawn.providers : {};
  const moduleNames = new Set(modules.map((m) => m.name));
  // Own keys only (Object.entries): a provider name that is merely inherited by `providers` is not a request.
  for (const [cap, value] of Object.entries(providers)) {
    if (!isObject(value)) throw new TypeError(`spawn.providers.${cap} must be an object`);
    if (POISON_KEYS.has(cap)) throw fail("E_WORKSPACE_SCHEMA", `spawn.providers.${cap}: capability name ${show(cap)} is refused (it would poison the payload's prototype)`, { path: `/spawn/providers/${cap}`, key: cap, reason: "poison-key" });
    assertNoReservedKey(value, `/spawn/providers/${cap}`);
    if (!moduleNames.has(cap)) throw fail("E_CAPABILITY_MISSING", `--provider ${cap}: the soul ${soul.name} does not resolve a capability named ${show(cap)} (modules: ${[...moduleNames].sort().join(", ") || "none"})`, { capability: cap, soul: soul.name, hint: "a provider payload targets one of the soul's resolved capabilities", modules: [...moduleNames].sort() });
  }
  const payloads = {}, origins = {};
  // The soul's slot payloads are checked whether or not the slot resolves to a module: a reserved key is a
  // schema fault of the soul, not of the spawn that happened to fill the slot.
  for (const slot of SLOTS) if (isObject(definition[slot])) assertNoReservedKey(definition[slot], `/${slot}`);
  for (const m of modules) {
    // Addendum 5: the manifest's declared defaults are the LOWEST layer, so the preview shows (and the
    // provider receives) e.g. identity.mode = local with its origin, not an absent key.
    const layers = [], sourced = [];
    const add = (payload, origin) => { layers.push(payload); sourced.push({ payload, origin }); };
    for (const [key, value] of Object.entries(manifestDefaultsPayload(m.manifest))) {
      add({ [key]: value }, { kind: "manifest-default", at: `oats.json#/settings/${key.replace(/~/g, "~0").replace(/\//g, "~1")}/default` });
    }
    // Decision 27 (K1″): a manifest may mark a settings key `hostOnly` — a host fact (a custody
    // path, a state directory) that only the deployment's own oats-local.yaml may supply. Every
    // committed or per-spawn layer is refused with that key present, BEFORE the merge, because the
    // provider receives one merged payload without provenance and cannot enforce this itself.
    const hostOnly = hostOnlyKeys(m.manifest);
    const committed = (payload, path, origin) => { assertNoHostOnlyKey(payload, path, hostOnly, m.name); add(payload, origin); };
    // #1719: the mirror — a key marked `committedOnly` must be the same for every deployment (a shared
    // task list), so the host layer and --provider are refused with it present, BEFORE the merge, for the
    // same reason. Marked both, no layer but the manifest default could set it: a fault of the manifest.
    const committedOnly = committedOnlyKeys(m.manifest);
    for (const key of committedOnly) {
      if (hostOnly.has(key)) throw fail(m.from.kind === "package" ? "E_PACKAGE_MANIFEST" : "E_CAPABILITY_MISSING", `${m.name} marks setting ${show(key)} both hostOnly and committedOnly, so no layer but its manifest default could set it — drop one of the two flags`, { capability: m.name, key, why: "settings-flag-conflict" });
    }
    const notCommitted = (payload, path, layer, at) => assertNoCommittedOnlyKey(payload, { path, layer, at, committedOnly, capability: m.name, capabilityLayer: m.layer });
    // The provider's settings are base ⊕ workspace ⊕ soul ⊕ host ⊕ spawn. Teams are not settings: they reach the
    // provider beside them (OATS_DEFAULT_TEAM*, OATS_TEAMS).
    if (WORKSPACE_PAYLOAD_SLOTS.includes(m.layer) && isObject(workspace?.[m.layer])) {
      assertNoReservedKey(workspace[m.layer], `/${m.layer}`);
      committed(workspace[m.layer], `/${m.layer}`, { kind: "workspace", at: `oats-workspace.yaml#/${m.layer}` });
    }
    if (m.layer && isObject(definition[m.layer])) { assertNoReservedKey(definition[m.layer], `/${m.layer}`); committed(definition[m.layer], `/${m.layer}`, { kind: "soul", at: `soul.yaml#/${m.layer}` }); }
    // A core setting followed to the effective id keeps the key it was written under in its provenance.
    const hostKey = aliased.spelling.host[m.name] ?? m.name, spawnKey = aliased.spelling.spawn[m.name] ?? m.name;
    if (Object.hasOwn(settings, m.name) && isObject(settings[m.name])) { assertHostSettings(settings[m.name], { capability: m.name, layer: m.layer, manifest: m.manifest }); add(settings[m.name], { kind: "host", at: `oats-local.yaml#/settings/${hostKey}` }); } // the host layer: hostOnly keys are legal here, committedOnly ones are not
    if (Object.hasOwn(providers, m.name) && isObject(providers[m.name])) {
      notCommitted(providers[m.name], `/spawn/providers/${spawnKey}`, "spawn", `--provider ${spawnKey}`);
      committed(providers[m.name], `/spawn/providers/${spawnKey}`, { kind: "spawn", at: `--provider ${spawnKey}` });
    }
    payloads[m.name] = mergePayload(...layers);
    origins[m.name] = payloadOrigins(sourced);
    // A value outside the manifest's `settings.<key>.values` is refused where it was set (assertSettingValues).
    assertSettingValues(m.manifest, payloads[m.name], { capability: m.name, atOf: (key) => origins[m.name][`/${key.replace(/~/g, "~0").replace(/\//g, "~1")}`]?.at ?? null });
  }

  // Each capability's own kernel range (its manifest's compatibility.oats) must admit the running
  // kernel: a package or member capability written for another kernel is refused before anything
  // is composed from it, never discovered at its first hook.
  for (const m of modules) {
    if (layerless.has(m.name)) continue;
    const c = kernelCompatibility({ ...m.manifest, capability: m.name }, kernel);
    if (c.ok) continue;
    const remedy = m.from.kind === "package"
      ? `pin a release of ${m.from.package} whose range admits ${kernel} in the workspace's packages:, or run a kernel the range admits`
      : `update ${m.name} in ${m.from.repoKey}, or run a kernel the range admits`;
    throw fail("E_CAPABILITY_INCOMPATIBLE", `${m.name} requires oats ${c.range}; this kernel is ${kernel} — ${remedy}`, { capability: m.name, range: c.range, kernel, from: m.from });
  }

  // Capability-defined agents (`agents:` in a manifest) were removed in 0.29.0: an agent ships as a
  // soul. A module still declaring them is refused before anything is composed from it.
  for (const m of modules) {
    if (m.manifest?.agents === undefined) continue;
    const agents = Array.isArray(m.manifest.agents) ? m.manifest.agents.filter((a) => typeof a === "string") : [];
    const how = "ship each agent as a soul — a package soul (`souls/<name>/` beside the package's capabilities, spawned as `oats spawn <package>/<name>`) or a member soul (`souls/<name>/` in a member) — and drop `agents:` from the manifest";
    const remedy = m.from.kind === "package" ? `pin a release of ${m.from.package} without \`agents:\`, or ${how}` : `in ${m.from.repoKey}: ${how}`;
    throw fail("E_CAPABILITY_AGENTS_REMOVED", `${m.name} declares \`agents:\` (${agents.join(", ") || "…"}); capability-defined agents were removed in OATS 0.29.0 — ${remedy}`, { capability: m.name, agents, from: m.from });
  }

  // The work briefing (design record 2026-12-07, section 1): a warning when no capability carries it. Two
  // carriers, or the core (by either id) at a version without one, are refused by composing the soul
  // (assertComposable), never by resolving it: a home's start resolves its soul too.
  if (composesNoBriefing(modules)) warnings.push(noWorkBriefingWarning(soul.name));

  // Compatibility floors (soul.compatibility) are constraints on PACKAGE versions.
  for (const [cap, range] of Object.entries(isObject(definition.compatibility) ? definition.compatibility : {})) {
    // A floor on the core by either id holds for the one core the soul composes (its two ids share their versions).
    const m = modules.find((x) => x.name === cap) ?? (isCoreCapability(cap) ? modules.find((x) => isCoreCapability(x.name)) : undefined);
    if (!m || m.from.kind !== "package") continue;
    const where = { capability: cap, package: m.from.package, version: m.from.version, range, soul: soul.name };
    // A git:<repo>@<OID> package carries the OID as its version: unversioned, so no floor can be met (even an all-digit OID).
    if (/^[0-9a-f]{40}$/i.test(String(m.from.version)) || !parseVersion(m.from.version)) {
      throw fail("E_COMPATIBILITY", `${cap}: package ${m.from.package} is pinned at ${show(m.from.version)}, which is not a version — the soul's floor ${show(range)} cannot be checked; pin a tagged version in packages.${m.from.package}`, { ...where, why: "unversioned" });
    }
    let ok;
    try { ok = satisfiesRange(m.from.version, range); }
    catch (e) { if (e?.code === "E_COMPATIBILITY") throw fail("E_COMPATIBILITY", `${cap}: ${e.message}`, { ...where, ...(e.details || {}) }); throw e; }
    if (!ok) {
      throw fail("E_COMPATIBILITY", `${cap}: package ${m.from.package} is pinned at v${m.from.version}, below the soul's floor ${show(range)} — bump packages.${m.from.package} in the workspace`, where);
    }
  }

  modules.sort((a, b) => byCodepoint(a.name, b.name));
  skills.sort((a, b) => byCodepoint(a.module, b.module) || byCodepoint(a.name, b.name));
  injects.sort((a, b) => byCodepoint(a.module, b.module));
  // L6: two fingerprints — declarations (what is composed, at which commits/versions) and payload (the merged
  // provider settings) — so a preview can say what changed; `revision` binds both, exactly as before.
  const decl = { resolutionApi: RESOLUTION_API, soul, modules, slots, skills, injects };
  const declRevision = revisionOf(decl);
  const payloadRevision = revisionOf(payloads);
  const revision = revisionOf({ declRevision, payloadRevision });
  // payloadOrigins is provenance only: it is derived from the same inputs the two revisions already
  // bind, so it does not enter either fingerprint. `teams` / `defaultTeam` (team model v2) and
  // `teamChoice` (the start's chosen team, or null) are deployment-local messaging state, not composition: they stay out of both fingerprints too.
  // `slotsFrom` (where each filled slot's capability came from) is provenance, like payloadOrigins: outside
  // both fingerprints, so the same capability reached another way is not a composition change. So are
  // `capabilitiesFrom` (the same per composed capability) and `turnedOff` (feature desktop-facts).
  const teams = reportRows(soulTeamsHere.teams), defaultTeam = soulTeamsHere.defaultTeam;
  const capabilitiesFrom = Object.fromEntries(modules.map((m) => [m.name, fromOfVia(viaOf.get(m.name))]));
  // `instructionOrder` (the order the modules' injects take in the composed AGENTS.md: the soul's listing,
  // then the workspace defaults' file order) is provenance too: reordering a soul's list is no composition change.
  const order = instructionOrder(composedWorkspace, composedSoul, declared).filter((name) => moduleNames.has(name));
  turnedOff.sort((a, b) => byCodepoint(a.name, b.name));
  // `warnings` (what preview, spawn and `doctor --soul` say about the composition: a default left out for
  // a layer it needs, no work briefing, a file naming the core's former id) is provenance too, outside both
  // fingerprints. So is `coreAliasConflict` (a file naming both core ids: aliasCoreDeclarations), present only
  // then: a plain field, so it survives a copy and a JSON round trip of the resolution, for the composition
  // check (assertComposable) to refuse.
  return deepFreeze({ ...decl, payloads, payloadOrigins: origins, teams, defaultTeam, teamChoice, slotsFrom, capabilitiesFrom, instructionOrder: order, turnedOff, warnings, ...(aliased.conflict ? { coreAliasConflict: { ...aliased.conflict } } : {}), declRevision, payloadRevision, revision });
}

/** Where a composed capability came from, as the Desktop names it (`layers.<layer>.from`): the soul's own
 *  entry → "soul"; defaults.<slot> or defaults.capabilities → "workspace". */
export function fromOfVia(via) {
  if (via === "soul") return "soul";
  if (typeof via === "string" && via.startsWith("defaults.")) return "workspace";
  return null;
}

function layerOf(manifest) {
  return SLOTS.includes(manifest?.layer) ? manifest.layer : null;
}
/** The layer slots a manifest needs filled (`requiresLayers`), as the manifest contract admits them. */
export function requiredLayersOf(manifest) {
  return Array.isArray(manifest?.requiresLayers) ? manifest.requiresLayers.filter((l) => SLOTS.includes(l)) : [];
}

/**
 * The composition check (design record 2026-12-07, sections 1 and 2): what composing a soul refuses and
 * resolving it does not, over its resolved modules ([{ name, manifest, from }]). A module whose required
 * layer no module fills → E_CAPABILITY_LAYER_MISSING (resolveSoul has already left out such a default, so
 * what remains is one the soul names); two carriers of the work briefing → E_WORK_BRIEFING_CONFLICT; the core
 * (by either id) without one → E_CORE_BRIEFING_MISSING; a file naming both core ids, which resolveSoul records
 * on its answer (`coreAliasConflict`) → E_CAPABILITY_ALIAS_CONFLICT. → the work briefing (lib/work-briefing.mjs
 * workBriefingOf), or null.
 * What it checks is one of two, named explicitly:
 * - `{ resolution }`: a soul's declarations, as resolveSoul resolved them: the resolution itself (or a copy of
 *   it, or one read back from JSON), never modules taken out of it, so a recorded conflict is never lost.
 * - `{ recorded }`: a home's recorded modules (instance upgrade), which carry no declarations to conflict.
 * Every operation that composes or validates a soul asks it: composing (lib/core.mjs
 * composeInstanceAgentsMd: spawn, inspect and doctor's composed instructions, instance upgrade), preparing a
 * soul as a spawn does (lib/instance-resolution.mjs prepareInstance: preview, inspect --soul, doctor --soul,
 * readiness --soul), soulSpawnability and operator coverage. Starting, restarting or reading an existing
 * home never does: a home keeps the modules it was composed with.
 */
export function assertComposable({ resolution, recorded } = {}, { soul, kernel = KERNEL_VERSION }) {
  let list;
  if (resolution !== undefined && recorded === undefined) {
    if (!isObject(resolution) || !Array.isArray(resolution.modules) || typeof resolution.declRevision !== "string") throw new TypeError("assertComposable: { resolution } is a resolution resolveSoul returned (its modules and declRevision), never one rebuilt from its modules");
    const conflict = resolution.coreAliasConflict;
    if (isObject(conflict) && typeof conflict.file === "string") throw fail("E_CAPABILITY_ALIAS_CONFLICT", `${conflict.file} names both ${OLD_CORE_CAPABILITY} and ${CORE_CAPABILITY}; keep ${CORE_CAPABILITY}.`, { file: conflict.file, capabilities: [OLD_CORE_CAPABILITY, CORE_CAPABILITY], soul });
    list = resolution.modules;
  } else if (Array.isArray(recorded) && resolution === undefined) list = recorded;
  else throw new TypeError("assertComposable: give { resolution } (a soul's declarations, as resolveSoul resolved them) or { recorded } (a home's recorded modules)");
  const filled = new Set(list.map((m) => layerOf(m?.manifest)).filter(Boolean));
  for (const m of list) {
    const layer = requiredLayersOf(m?.manifest).find((l) => !filled.has(l));
    if (layer) throw fail("E_CAPABILITY_LAYER_MISSING", `${m.name} needs a ${layer} capability, and ${soul} has ${layer}: none. Fill the ${layer} slot, or turn ${m.name} off for ${soul}.`, { capability: m.name, layer, soul });
  }
  return workBriefingOf(list, { soul, kernel });
}

/**
 * Membership gate (decision 1, contract §3): the soul must be one discovery actually listed — a soul of a
 * CONFIRMED member row (same repoKey, name and commit), an `external[]` soul, or (standalone) the repo's own.
 * A soul of an unconfirmed member → E_MEMBERSHIP_UNCONFIRMED { repoKey, reason }; a soul of a repo the
 * workspace does not list → E_NOT_A_MEMBER; a row that does not carry this soul → E_MEMBERSHIP_UNCONFIRMED { reason: "stale" }.
 */
function assertSoulDiscovered(discovery, soulEntry) {
  const { name, repoKey } = soulEntry;
  const where = { soul: name, repoKey };
  const sameSoul = (s) => isObject(s) && s.name === name && sameRepo(s.repoKey, repoKey) && (s.commit ?? null) === (soulEntry.commit ?? null);
  if (typeof soulEntry.package === "string") {
    // A package soul: the discovery listed it from the lock, at this package's locked commit.
    if ((discovery?.packageSouls || []).some((s) => sameSoul(s) && s.package === soulEntry.package)) return;
    throw fail("E_PACKAGE_MISSING", `soul ${soulEntry.package}/${name}: the discovery does not list it at ${short(soulEntry.commit)} — the soul entry is stale; run \`oats sync\` and discover again`, { ...where, package: soulEntry.package, reason: "stale" });
  }
  if ((discovery?.external || []).some((e) => sameSoul(e?.soul))) return;
  const row = memberRow(discovery, repoKey);
  if (!row) throw fail("E_NOT_A_MEMBER", `soul ${name}: ${repoKey} is not a member of the workspace${discovery?.key ? ` ${discovery.key}` : ""} (nor an external soul) — a soul is spawned from a confirmed member or an external entry`, { ...where, reason: "not-listed" });
  if (!row.confirmed && !(discovery?.standalone === true)) {
    throw fail("E_MEMBERSHIP_UNCONFIRMED", `soul ${name}: ${repoKey} is listed but its membership is not confirmed (${row.reason || "unconfirmed"}${row.detail ? `: ${row.detail}` : ""}) — an unconfirmed member contributes nothing but its row`, { ...where, reason: row.reason || "unconfirmed", detail: row.detail ?? null });
  }
  if (!(row.souls || []).some(sameSoul)) {
    throw fail("E_MEMBERSHIP_UNCONFIRMED", `soul ${name}: ${repoKey}@${short(row.commit)} does not list it at that commit — the soul entry is stale or fabricated; re-run discovery`, { ...where, reason: "stale", commit: row.commit, soulCommit: soulEntry.commit ?? null });
  }
}

export { CONTRACT_DOC as RESOLVE_CONTRACT };

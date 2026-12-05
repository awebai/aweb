/**
 * The private `org-source-read` entry: the write-free source reader of `aw org check` (aweb-adyx.31), run by the
 * native executable through the bundle's guard (`framework/aweb-framework`), never by an operator. Its contract is
 * AW Tests' reader contract v17 (sha256 5674508c…), wire version 8, and the private-entry section of the aw CLI
 * design, docs/design/aweb-cli.md §2.8.2, whose decoder it matches (at 988b119d in the aweb repository).
 *
 * One request on stdin (at most REQUEST_LIMIT bytes, one closed JSON object, `v` 8), one envelope on stdout
 * (`{schemaVersion: 1, ok: true, result}` or `{schemaVersion: 1, ok: false, error: {code, message, details}}`, then
 * one newline), and the exit status the guard sets from entry's answer: 0 with `ok: true`, 1 with `ok: false`.
 *
 * It reads this host's remote cache only, through an offline, read-only read session: no remote is reached and
 * nothing under the cache root is written (lib/remote.mjs OFFLINE and READ-ONLY). The cache root is the one startup
 * uses: OATS_REMOTE_CACHE of the entry's `env` (remoteCacheDirOf), else defaultCacheRoot. HOME and PATH reach git
 * and the default root through the kernel's own process-environment reads; the guard passes `process.env`, so in
 * the launch they are the one environment the launcher built.
 */
import { existsSync, readFileSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { parseStrictJson } from "./canonical-json.mjs";
import { PACKAGE_ID_RE, officialPackageCatalog } from "./package-catalog.mjs";
import { LOCK_FILE, bindRemote, packageProviding, readLockIfPresent, readPackageManifests } from "./packages.mjs";
import * as kernelRemote from "./remote.mjs";
import { createReadSession, defaultCacheRoot, parseRepoRef, remoteCacheDirIsRelative, remoteCacheDirOf, treeVerification } from "./remote.mjs";
import { memberRef, packageRef, resolveCapabilityChoice } from "./resolve.mjs";
import { discoverPackageSouls, discoverRepo, memberRowByKey, observeWorkspace, readDeclaration } from "./workspace.mjs";
import { sameRepo } from "./repo-moves.mjs";

/** The request's version, which the result repeats. */
export const VERSION = 8;
/** The largest request read from stdin, in bytes (§2.8.2 part 5). */
export const REQUEST_LIMIT = 64 * 1024;
/** The most repository rows, and the most package rows, one request may hold (v4 §3). */
export const ROW_LIMIT = 64;
/** The bound of a returned path, a source and a lock path, in UTF-8 bytes (v8 §3). */
export const PATH_BYTES = 1024;
/** At most this many items per row: souls, capabilities, resolutions, problems and skipped entries (v4 §3). */
const ITEM_LIMIT = 4096;
/** The bound of a package id and of a version, in UTF-8 bytes (v8 §3). */
export const NAME_BYTES = 256;
/** The bound of an untrusted diagnostic message, in UTF-8 bytes (v8 §3). */
export const MESSAGE_BYTES = 300;
/** How long the read session's remote steps may run, from the entry's start: inside the launcher's 120 s limit, so
 *  a step the deadline ends is a typed `timeout` row and the answer is still written (§2.8.2 part 5). */
export const DEADLINE_MS = 110_000;

const bytesOf = (text) => Buffer.byteLength(text, "utf8");

// ---------------------------------------------------------------------------
// v8 §4.1 and §4.2: a framework read error as the incomplete row it becomes
// ---------------------------------------------------------------------------

const SIGNAL_RE = /^SIG[A-Z0-9]{1,12}$/;
const START_RE = /^E[A-Z0-9_]{1,62}$/;
const GIT_VERSION_RE = /^[0-9]{1,4}\.[0-9]{1,4}[0-9A-Za-z.+_-]{0,56}$/;
const isStatusCode = (value) => Number.isInteger(value) && value >= 2 && value <= 255;
const matching = (re, value) => (typeof value === "string" && re.test(value) ? value : null);

/** The `git-failed` diagnostics, normalised before encoding (v8 §4.1): each kept only when the row may carry it,
 *  and of those still set, only the first of status_code, signal, start. All three keys are always written. */
function gitFailedDiagnostics(details) {
  const status_code = isStatusCode(details.status) ? details.status : null;
  const signal = matching(SIGNAL_RE, details.signal);
  const start = matching(START_RE, details.start);
  if (status_code !== null) return { status_code, signal: null, start: null };
  if (signal !== null) return { status_code: null, signal, start: null };
  return { status_code: null, signal: null, start };
}

/** `text` cut to at most MESSAGE_BYTES UTF-8 bytes, at a code-point boundary. */
function boundedMessage(text) {
  let out = "", used = 0;
  for (const point of String(text)) {
    const size = bytesOf(point);
    if (used + size > MESSAGE_BYTES) break;
    out += point;
    used += size;
  }
  return out;
}

/**
 * The incomplete row's reason and its typed fields for a framework read error (v8 §4.2), decided by the error's
 * code and `details.reason` and its typed detail flags, never by its message. Every E_REMOTE_UNREADABLE reason the
 * table does not name, now or later, is `unreadable`, never `not-cached`. With `message`, the error's message is
 * carried as untrusted diagnostic text of at most MESSAGE_BYTES.
 */
export function incompleteOf(error, { message = false } = {}) {
  const details = error?.details ?? error?.provenance ?? {};
  const row = rowReasonOf(error?.code, details);
  if (message && typeof error?.message === "string" && error.message) row.message = boundedMessage(error.message);
  return row;
}
function rowReasonOf(code, details) {
  if (code !== "E_REMOTE_UNREADABLE") return { reason: "unreadable" };
  switch (details.reason) {
    case "old-git": return { reason: "old-git", git_version: matching(GIT_VERSION_RE, details.version) };
    case "damaged": return { reason: "damaged" };
    case "cache": return { reason: "cache" };
    case "not-cached": return details.corrupt === true ? { reason: "not-cached", corrupt: true } : { reason: "not-cached" };
    case "timeout": return { reason: "timeout" };
    case "git-failed": return { reason: "git-failed", ...gitFailedDiagnostics(details) };
    case "unknown": if (details.cancelled === true) return { reason: "unknown", cancelled: true }; return { reason: "unreadable" };
    default: return { reason: "unreadable" };
  }
}

/** The code/reason pairs an `unresolved` choice may carry, each with its remedy at aw (v16 §1 item 5). A code not
 *  named here carries no reason. */
const RESOLUTION_REASONS = new Map([
  ["E_NOT_A_MEMBER", new Set(["not-listed", "not-read"])],
  ["E_PACKAGE_MISSING", new Set(["not-verified", "undeclared", "no-lock", "no-catalog"])],
  ["E_WORKSPACE_SCHEMA", new Set(["manifest-contract"])],
]);

/**
 * A choice the resolver refused, as the result carries it (v16 §1 item 5). `code` is the resolver's. `reason` is a
 * mapped pair, else null, now or later: an E_REMOTE_UNREADABLE reason by the §4.2 row map without its diagnostic
 * keys; `ambiguous` when packageProviding's typed `details.ambiguous` names two or more packages (the list itself is
 * never sent). With E_NOT_A_MEMBER and a reason, `repoKey` is the caller's key for it (the matched requested source
 * for not-read, the looked-up key for not-listed); with none that the wire can carry, the reason is null and no
 * repoKey is sent, so the choice never makes the whole result malformed. `message` is bounded untrusted text.
 */
export function unresolvedOf(error, { repoKey = null } = {}) {
  const details = error?.details ?? error?.provenance ?? {};
  const code = error.code;
  let reason = null;
  if (code === "E_REMOTE_UNREADABLE") reason = rowReasonOf(code, details).reason;
  else if (RESOLUTION_REASONS.get(code)?.has(details.reason)) reason = details.reason;
  else if (code === "E_PACKAGE_MISSING" && Array.isArray(details.ambiguous) && details.ambiguous.length >= 2) reason = "ambiguous";
  const out = { code, reason };
  if (code === "E_NOT_A_MEMBER" && reason !== null) {
    if (typeof repoKey === "string" && repoKey !== "" && bytesOf(repoKey) <= PATH_BYTES) out.repoKey = repoKey;
    else out.reason = null;
  }
  out.message = boundedMessage(typeof error.message === "string" ? error.message : "");
  return out;
}

// ---------------------------------------------------------------------------
// the request (v3 §3 and §7.4, v8 §3): one closed object, refused whole
// ---------------------------------------------------------------------------

/** A refusal of the whole request: the envelope's own error, with no rows. */
class Refusal extends Error {
  constructor(code, message, details) { super(message); this.code = code; this.details = details; }
}
const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const hasOnly = (value, required, optional = []) => {
  const keys = Object.keys(value);
  return required.every((k) => keys.includes(k)) && keys.every((k) => required.includes(k) || optional.includes(k));
};

/** A declared repository in forge form, `host/owner/repo`, exactly the key the framework gives it (v2 §2). */
function isForgeSource(source) {
  if (typeof source !== "string" || bytesOf(source) > PATH_BYTES || source.split("/").length !== 3) return false;
  try { return parseRepoRef(`git:${source}`).key === source; } catch { return false; }
}

/** The request decoded and checked, or a Refusal. `bytes` is at most REQUEST_LIMIT. */
function decodeRequest(bytes) {
  let request;
  try { request = parseStrictJson(bytes); }
  catch { throw new Refusal("E_REQUEST_INVALID", "the request is not one JSON object", { v: null }); }
  const v = isObject(request) && Number.isInteger(request.v) ? request.v : null;
  if (v !== VERSION) throw new Refusal("E_REQUEST_INVALID", `the request's version must be ${VERSION}`, { v });
  const refuse = (message) => { throw new Refusal("E_REQUEST_INVALID", message, { v }); };
  if (!hasOnly(request, ["v", "repositories", "packages"], ["deployment"])) refuse("the request holds exactly v, repositories, packages and an optional deployment");
  if (!Array.isArray(request.repositories) || !Array.isArray(request.packages)) refuse("repositories and packages are lists");
  if (request.repositories.length > ROW_LIMIT || request.packages.length > ROW_LIMIT) refuse(`a request holds at most ${ROW_LIMIT} repositories and ${ROW_LIMIT} packages`);
  const sources = new Set();
  for (const row of request.repositories) {
    if (!isObject(row) || !hasOnly(row, ["source"]) || !isForgeSource(row.source)) refuse("a repository row is { source } in forge form, host/owner/repo");
    if (sources.has(row.source)) refuse("a repository is requested once");
    sources.add(row.source);
  }
  const ids = new Set();
  for (const row of request.packages) {
    if (!isObject(row) || !hasOnly(row, ["id", "version"])) refuse("a package row is { id, version }");
    if (typeof row.id !== "string" || !PACKAGE_ID_RE.test(row.id) || bytesOf(row.id) > NAME_BYTES) refuse("a package id is a package id of at most 256 bytes");
    if (typeof row.version !== "string" || !row.version || bytesOf(row.version) > NAME_BYTES) refuse("a package version is a non-empty string of at most 256 bytes");
    if (ids.has(row.id)) refuse("a package is requested once");
    ids.add(row.id);
  }
  if ("deployment" in request) {
    const deployment = request.deployment;
    // Used exactly as given (v3 §7.5): a normalised absolute directory other than the root, so the lock it names is
    // the request's deployment plus "/oats-lock.json", byte for byte.
    if (typeof deployment !== "string" || !isAbsolute(deployment) || resolve(deployment) !== deployment || deployment === "/") {
      throw new Refusal("E_DEPLOYMENT_INVALID", "the deployment is a normalised absolute directory", { v });
    }
    if (bytesOf(lockPathOf(request.deployment)) > PATH_BYTES) refuse(`the deployment's lock path is over ${PATH_BYTES} bytes`);
  }
  return request;
}
/** The lock file of `deployment`, as every package row reports it (v3 §7.5). */
const lockPathOf = (deployment) => join(deployment, LOCK_FILE);

/** The cache root the entry reads and its basis, from `env` (remoteCacheDirOf), or a Refusal of a relative value:
 *  the entry runs in `/`, where a relative value would name another directory than in the caller's shell. */
function cacheOf(env) {
  if (remoteCacheDirIsRelative(env)) {
    throw new Refusal("E_CACHE_ROOT_INVALID", "OATS_REMOTE_CACHE must be an absolute path", { v: VERSION, variable: "OATS_REMOTE_CACHE", fault: "relative" });
  }
  const root = remoteCacheDirOf(env);
  return root === undefined ? { root: defaultCacheRoot(), basis: "default" } : { root, basis: "OATS_REMOTE_CACHE" };
}

// ---------------------------------------------------------------------------
// the read
// ---------------------------------------------------------------------------

/** The v8 result for a decoded request, read under `session` from the cache at `cache.root`. */
async function readSources(request, { cache, session }) {
  const remoteOptions = { cacheDir: cache.root, session };
  const remote = bindRemote(kernelRemote, remoteOptions);
  const declaration = request.repositories.length ? await declarationOf(request.deployment, { remoteOptions }) : null;
  const reads = [];
  for (const { source } of request.repositories) {
    reads.push(declaration?.unread
      ? { source, ref: null, unread: declaration.unread }
      : await readRepository(source, declaration ? declaration.refOf(source) : `git:${source}`, { remote, remoteOptions }));
  }
  const packages = [];
  const lock = lockOf(request.deployment);
  const read = new Map();
  for (const row of request.packages) packages.push(await packageRow(row, lock, { remote, remoteOptions, read }));
  const context = resolutionContext(request, reads, lock, packages, { remoteOptions });
  if (read.size) await describePackageSouls(read, lock.lock, context);
  const repositories = [];
  for (const repo of reads) repositories.push(boundedRepositoryRow(await repositoryRow(repo, context)));
  return { v: VERSION, cache, repositories, packages: packages.map(boundedPackageRow) };
}

/**
 * The deployment's declaration of which ref each requested repository is observed under (v14 §2.1), as startup reads
 * it, with no walk and no side effect: exactly `<deployment>/oats-local.yaml`, opened once and validated by the
 * existing readDeclaration (loadLocal's parser, without its walk, recordLocalInput or resolvedDeployment); after a
 * successful read only, the existence of startup's legacy `oats-config.yaml` beside it; then either the `standalone:`
 * ref, or the `workspace:` host observed in this session and its oats-workspace.yaml read by observeWorkspace.
 * → `{ refOf(source) }`, or `{ unread }` with the closed `workspace-unread` fault (§2.1 item 4).
 */
async function declarationOf(deployment, { remoteOptions }) {
  if (deployment === undefined) return null;
  const unread = (fault, error, extra = {}) => ({ unread: { reason: "workspace-unread", fault, ...extra, ...messageOf(error) } });
  const file = join(deployment, "oats-local.yaml");
  let bytes;
  try { bytes = readFileSync(file); }
  catch (error) { return unread(error?.code === "ENOENT" ? "local-missing" : "local-invalid", error); }
  const declared = readDeclaration("local", bytes, { kind: "local", path: file });
  if (declared.problems) return unread("local-invalid", { message: declared.problems.map((p) => `${p.path || "/"}: ${p.message}`).join("; ") });
  if (existsSync(join(deployment, "oats-config.yaml"))) return unread("local-invalid", { message: `${join(deployment, "oats-config.yaml")}: a 0.25 deployment's configuration beside oats-local.yaml` });
  const local = declared.value;
  const keyOf = (ref) => kernelRemote.parseRepoRef(ref, remoteOptions).key;
  if (typeof local.standalone === "string" && local.standalone) {
    let key;
    try { key = keyOf(local.standalone); } catch (error) { if (error?.code === "E_REPO_REF") return unread("local-invalid", error); throw error; }
    return { refOf: (source) => (sameRepo(source, key) ? local.standalone : `git:${source}`) };
  }
  try { keyOf(local.workspace); } catch (error) { if (error?.code === "E_REPO_REF") return unread("local-invalid", error); throw error; }
  let host;
  try { host = await observeWorkspace(local.workspace, { remote: kernelRemote, remoteOptions }); }
  catch (error) {
    if (!isRefusal(error)) throw error;
    if (error.code === "E_REPO_REF") return unread("local-invalid", error);
    if (["E_WORKSPACE_SCHEMA", "E_REMOTE_FILE_OVERSIZE", "E_REMOTE_TREE_UNSAFE"].includes(error.code)) return unread("host-invalid", error);
    const projected = rowReasonOf(error.code, error.details ?? error.provenance ?? {});
    if (projected.cancelled === true) throw error; // a cancelled read ends the entry (§4)
    return unread("host-unread", error, { host: projected });
  }
  // The host's own key is observed under the `workspace:` ref, listed or not; every other requested key under the
  // ref startup's own memberRef gives it (the member's ref as written, through currentRepoKey), else git:<key>.
  return { refOf: (source) => (sameRepo(source, host.key) ? local.workspace : memberRef({ workspace: host.workspace }, kernelRemote, source)) };
}
const messageOf = (error) => (typeof error?.message === "string" && error.message ? { message: boundedMessage(error.message) } : {});

/** One requested repository read offline under `ref`: its head as this host recorded it, then startup's own
 *  discoverRepo at that head in the same session (which reuses the one observation), or the refusal that ended it. */
async function readRepository(source, ref, { remote, remoteOptions }) {
  try {
    const obs = await remote.observeRemote(ref);
    const repo = await discoverRepo(ref, { remote: kernelRemote, remoteOptions });
    if (repo.commit !== obs.commit) throw new Error(`org-source-read: ${source} was observed at two heads in one session`);
    return { source, ref, obs, repo };
  } catch (error) {
    if (!isRefusal(error)) throw error;
    return { source, ref, error };
  }
}

/** What every soul's resolutions are decided against (v4 §1.1, v5 §1): the requested repositories as discovery
 *  member rows (read: confirmed; not read: unconfirmed, `not-read`) with their problems, the requested packages as
 *  the declared ones, the deployment's lock, and each requested package row's status (the gate). */
function resolutionContext(request, reads, lock, packageRows, { remoteOptions }) {
  const members = reads.map((r) => (r.error || r.unread)
    ? { key: r.source, ref: r.ref, commit: null, confirmed: false, reason: "not-read", souls: [], capabilities: [], publishes: null }
    : { key: r.obs.key, ref: r.ref, commit: r.obs.commit, confirmed: true, souls: r.repo.souls, capabilities: r.repo.capabilities, publishes: r.repo.publishes ?? null });
  const requested = Object.fromEntries(request.packages.map((p) => [p.id, p.version]));
  return {
    discovery: { key: null, standalone: false, workspace: { packages: requested }, members, problems: reads.flatMap((r) => r.repo?.problems ?? []) },
    lock: lock.state === "read" ? lock.lock : null,
    lockError: lock.state === "lock-invalid" ? lock.error : null,
    requested,
    status: new Map(packageRows.map((row) => [row.id, row.status])),
    remoteOptions,
  };
}

/** A requested repository's row (v3 §3, v4 §2): `read`, exactly discoverRepo's catalogue at the recorded head with
 *  each soul's resolutions, or `incomplete` with the §4.2 reason of the read's refusal. */
async function repositoryRow(repo, context) {
  if (repo.unread) return { source: repo.source, status: "incomplete", ...repo.unread };
  if (repo.error) return { source: repo.source, status: "incomplete", ...incompleteOf(repo.error, { message: true }) };
  const souls = [];
  for (const soul of repo.repo.souls) souls.push({ name: soul.name, path: soul.path, private: soul.private === true, resolutions: await resolutionsOf(soul, context) });
  return {
    source: repo.source, status: "read", key: repo.obs.key, commit: repo.obs.commit, observed_at: repo.obs.observedAt,
    souls,
    capabilities: repo.repo.capabilities.map((c) => ({ name: c.name, path: c.path, private: c.private === true })),
    problems: repo.repo.problems.map((p) => problemOf(p.code, p.path, p.message)),
    souls_skipped: [...(repo.repo.soulsSkipped ?? [])],
  };
}

/** A read repository row within its enumeration bounds (v3 §7.4), else `over-budget` with one `limit`: `items`
 *  (souls, capabilities, resolutions, problems and skipped entries) first, then `path-bytes`. */
function boundedRepositoryRow(row) {
  if (row.status !== "read") return row;
  const over = (limit) => ({ source: row.source, status: "incomplete", reason: "over-budget", limit });
  const items = row.souls.length + row.capabilities.length + row.problems.length + row.souls_skipped.length + row.souls.reduce((n, soul) => n + soul.resolutions.length, 0);
  if (items > ITEM_LIMIT) return over({ name: "items", value: ITEM_LIMIT });
  const paths = [...row.souls.map((soul) => soul.path), ...row.capabilities.map((c) => c.path), ...row.problems.map((p) => p.path), ...row.souls_skipped];
  if (paths.some((path) => bytesOf(path) > PATH_BYTES)) return over({ name: "path-bytes", value: PATH_BYTES });
  return row;
}

/** The deployment's lock as the package rows see it: none asked for, absent, invalid, or read (readLockIfPresent,
 *  which opens only `<deployment>/oats-lock.json`). */
function lockOf(deployment) {
  if (deployment === undefined) return { state: "no-deployment" };
  const file = lockPathOf(deployment);
  try {
    const lock = readLockIfPresent(deployment);
    return lock === null ? { state: "no-lock", file } : { state: "read", file, lock };
  } catch (error) {
    if (error?.code === "E_LOCK_SCHEMA") return { state: "lock-invalid", file, error };
    throw error;
  }
}

/** One requested package's row (v3 §7.1; v8 §3 for field-bytes and its precedence). */
async function packageRow({ id, version }, lock, { remote, remoteOptions, read }) {
  const head = { id, version };
  if (lock.state === "no-deployment") return { ...head, status: "not-verified", why: "no-deployment" };
  if (lock.state !== "read") return { ...head, status: "not-verified", why: lock.state, lock: lock.file };
  const entry = Object.hasOwn(lock.lock.packages, id) ? lock.lock.packages[id] : null;
  if (!entry) return { ...head, status: "not-verified", why: "no-entry", lock: lock.file };
  if (entry.version !== version) return { ...head, status: "not-verified", why: "version-differs", lock: lock.file };
  // startup's validateLock admits any non-empty path; one the wire cannot carry refuses this row only, and is not shown.
  if (!isWirePath(entry.path)) return { ...head, status: "not-verified", why: "path-invalid", lock: lock.file };
  for (const [field, value] of [["pin.source", entry.source], ["pin.path", entry.path]]) {
    if (bytesOf(value) > PATH_BYTES) return { ...head, status: "incomplete", reason: "over-budget", lock: lock.file, limit: { name: "field-bytes", field, value: PATH_BYTES } };
  }
  // pin.source is the lock entry's own source, byte for byte; its url is only where the framework reads it from.
  const pin = { source: entry.source, commit: entry.commit, path: entry.path, integrity: entry.integrity, lock: lock.file };
  const incomplete = (error) => ({ ...head, status: "incomplete", pin, ...incompleteOf(error, { message: true }) });
  let ref;
  try {
    // A recorded url first; the bundled catalogue only for a catalogue entry without one (v9 §2.2).
    const catalog = entry.source === `catalog:${id}` && !entry.url ? officialPackageCatalog() : null;
    ref = packageRef(id, entry, catalog, kernelRemote);
    if (!treeVerification(ref, entry.commit, entry.path, entry.integrity, remoteOptions).holds()) {
      return { ...head, status: "not-verified", why: "not-recorded", lock: lock.file };
    }
  } catch (error) {
    if (isRefusal(error)) return incomplete(error);
    throw error;
  }
  let manifests;
  try { manifests = await readPackageManifests(remote, ref, entry.commit, entry.path, { id, version: entry.version, commit: entry.commit, path: entry.path }); }
  catch (error) {
    if (error?.code === "E_PACKAGE_MANIFEST") {
      return { ...head, status: "verified", pin, capabilities: [], souls: [], problems: [problemOf(error.code, entry.path, error.message)], souls_skipped: true };
    }
    if (isRefusal(error)) return incomplete(error);
    throw error;
  }
  const capabilities = manifests.capabilities.map((c) => ({ name: c.name, dir: c.dir, private: c.manifest.private === true }));
  const row = { ...head, status: "verified", pin, capabilities, souls: [], problems: [], souls_skipped: false };
  read.set(id, { entry, manifests, row });
  return row;
}

/** The souls, problems and skipped flag of every package whose manifests were read: one startup discovery
 *  (discoverPackageSouls) over exactly those packages, so a collision between two of them is seen as startup sees
 *  it; then each soul's resolutions, once every requested row's status is known (the gate, v9 §1.2). */
async function describePackageSouls(read, lock, context) {
  const ids = [...read.keys()];
  const discovered = await discoverPackageSouls(
    { packages: Object.fromEntries(ids.map((id) => [id, read.get(id).entry.version])) },
    { lockfileVersion: lock.lockfileVersion, packages: Object.fromEntries(ids.map((id) => [id, read.get(id).entry])) },
    { remote: kernelRemote, remoteOptions: context.remoteOptions },
  );
  for (const [id, { manifests, row }] of read) {
    const definitions = new Map(discovered.souls.filter((soul) => soul.package === id).map((soul) => [soul.name, soul]));
    row.problems = discovered.problems.filter((p) => p.package === id).map((p) => problemOf(p.code, p.path, p.message));
    row.souls_skipped = discovered.skipped.includes(id) || manifests.souls.some((soul) => !definitions.has(soul.name));
    for (const soul of manifests.souls) {
      const definition = definitions.get(soul.name);
      row.souls.push({ name: soul.name, path: soul.path, dir: soul.dir, resolutions: definition ? await resolutionsOf(definition, context) : [] });
    }
  }
}

/** One resolution per choice in the soul's own `capabilities`, in its declared order (v4 §1): `off`, or the startup
 *  resolver's answer for that one choice (resolveCapabilityChoice), with nothing composed. A choice whose selected
 *  package is requested but not verified is refused before the resolver runs (v9 §1.2). */
async function resolutionsOf(soulEntry, { discovery, lock, lockError, requested, status, remoteOptions }) {
  const choices = isObject(soulEntry.definition?.capabilities) ? soulEntry.definition.capabilities : {};
  const out = [];
  for (const [name, choice] of Object.entries(choices)) {
    if (choice === "off") { out.push({ name, choice: "off" }); continue; }
    const head = { name, choice: { from: choice.from } };
    // An invalid lock is the lock reader's own E_LOCK_SCHEMA for every package choice (v16 §1 item 2), never a
    // misleading no-lock. A member choice reads the lock only for a hint (lookupMember), so it keeps its answer.
    if (lockError && (choice.from === "package" || (choice.from === "here" && typeof soulEntry.package === "string"))) {
      out.push({ ...head, unresolved: unresolvedOf(lockError) });
      continue;
    }
    const selected = selectedPackageOf(soulEntry, name, choice.from, lock);
    if (selected !== null && Object.hasOwn(requested, selected) && status.get(selected) !== "verified") {
      out.push({ ...head, unresolved: unresolvedOf(Object.assign(new Error(`${name}: package ${selected} provides it, and its pinned tree is not verified on this host`), { code: "E_PACKAGE_MISSING", details: { reason: "not-verified", id: selected } })) });
      continue;
    }
    try {
      const { integrity, ...resolved } = await resolveCapabilityChoice(discovery, soulEntry, { name, from: choice.from, via: "soul" }, { lock, catalog: officialPackageCatalog(), remoteOptions });
      void integrity; // the pin row carries it (v4 §1)
      out.push({ ...head, resolved });
    } catch (error) {
      // A read the command cancelled ends the entry (§4); it is never a choice's answer.
      if (!isRefusal(error) || rowReasonOf(error.code, error.details ?? error.provenance ?? {}).cancelled === true) throw error;
      out.push({ ...head, unresolved: unresolvedOf(error, { repoKey: attemptedKeyOf(error, discovery) }) });
    }
  }
  return out;
}

/** The key an E_NOT_A_MEMBER refusal names on the wire (v16 §1 item 5): for `not-read`, the requested source of the
 *  row the resolver matched (memberRowByKey, through currentRepoKey), never the soul's own spelling; for
 *  `not-listed`, the key the resolver looked up. null when there is none. */
function attemptedKeyOf(error, discovery) {
  const details = error?.details ?? {};
  if (error?.code !== "E_NOT_A_MEMBER" || typeof details.repoKey !== "string") return null;
  if (details.reason === "not-read") return memberRowByKey(discovery.members, details.repoKey)?.key ?? null;
  return details.repoKey;
}

/** The package the startup resolver would read for a package choice (lookupChoice): the soul's own package for
 *  `from: here` in a package soul, else the one locked package providing the capability. null when none, or when
 *  the lock names several (the resolver's own refusal reports that). */
function selectedPackageOf(soulEntry, name, from, lock) {
  if (from === "here" && typeof soulEntry.package === "string") return soulEntry.package;
  if (from !== "package") return null;
  try { return packageProviding(lock, name)?.id ?? null; } catch { return null; }
}

/** A verified package row within its enumeration bounds (v3 §7.4, v8 §3), else the over-budget row with its full
 *  pin and one `limit`: `items` first, then `path-bytes`. */
function boundedPackageRow(row) {
  if (row.status !== "verified") return row;
  const over = (limit) => ({ id: row.id, version: row.version, status: "incomplete", reason: "over-budget", pin: row.pin, limit });
  const items = row.souls.length + row.capabilities.length + row.problems.length + row.souls.reduce((n, soul) => n + soul.resolutions.length, 0);
  if (items > ITEM_LIMIT) return over({ name: "items", value: ITEM_LIMIT });
  const paths = [...row.capabilities.map((c) => c.dir), ...row.souls.flatMap((soul) => [soul.path, soul.dir]), ...row.problems.map((p) => p.path)];
  if (paths.some((path) => bytesOf(path) > PATH_BYTES)) return over({ name: "path-bytes", value: PATH_BYTES });
  return row;
}

/** A relative path as the result carries one (v5 §2): `/`-separated, not absolute, no empty, `.` or `..` segment. */
const isWirePath = (path) => typeof path === "string" && path.split("/").every((segment) => segment !== "" && segment !== "." && segment !== "..");

/** A kernel refusal (a typed E_ code), as opposed to a defect. */
const isRefusal = (error) => typeof error?.code === "string" && /^E_[A-Z0-9_]{1,62}$/.test(error.code);
/** A problem entry as rows carry it: `{code, path, message}`, its message bounded and untrusted. */
const problemOf = (code, path, message) => ({ code, path, message: boundedMessage(message ?? "") });

// ---------------------------------------------------------------------------
// the callable the guard invokes
// ---------------------------------------------------------------------------

/** stdin's first REQUEST_LIMIT + 1 bytes at most: what the entry reads before it refuses an over-limit request. */
async function readRequestBytes(stdin) {
  const chunks = [];
  let size = 0;
  for await (const chunk of stdin) {
    const buffer = Buffer.from(chunk);
    chunks.push(buffer);
    size += buffer.length;
    if (size > REQUEST_LIMIT) break;
  }
  return Buffer.concat(chunks).subarray(0, REQUEST_LIMIT + 1);
}

/** Write `envelope` and one newline to `stdout` in one write, and settle once it is flushed. */
function writeEnvelope(stdout, envelope) {
  return new Promise((resolve, reject) => {
    stdout.write(`${JSON.stringify(envelope)}\n`, (error) => (error ? reject(error) : resolve()));
  });
}

/**
 * The one callable of this entry (§2.8.2, "The internal callable"): reads one request from `stdin`, answers one
 * envelope on `stdout` and resolves, once it is flushed, to 0 (`ok: true`) or 1 (`ok: false`). It never calls
 * process.exit. On SIGTERM, or an error on stdin or stdout, it closes its read session (which ends every git it
 * started), removes its handlers, writes nothing and rejects; Node's exit path reaps any git still live.
 */
export async function entry({ stdin, stdout, env }) {
  const session = createReadSession({ offline: true, readOnly: true, deadline: Date.now() + DEADLINE_MS });
  let interrupt;
  const interrupted = new Promise((_, reject) => { interrupt = reject; });
  interrupted.catch(() => {});
  const onSignal = () => interrupt(new Error("org-source-read: ended by SIGTERM"));
  const onStreamError = (error) => interrupt(Object.assign(new Error("org-source-read: a stream broke"), { cause: error }));
  process.on("SIGTERM", onSignal);
  stdin.on("error", onStreamError);
  stdout.on("error", onStreamError);
  try {
    const answer = await Promise.race([answerOf({ stdin, env, session }), interrupted]);
    await Promise.race([writeEnvelope(stdout, answer), interrupted]);
    return answer.ok ? 0 : 1;
  } finally {
    await session.close();
    process.off("SIGTERM", onSignal);
    stdin.off("error", onStreamError);
    stdout.off("error", onStreamError);
  }
}

/** The envelope for the request on `stdin`: a result, or the request's refusal. */
async function answerOf({ stdin, env, session }) {
  try {
    const bytes = await readRequestBytes(stdin);
    if (bytes.length > REQUEST_LIMIT) throw new Refusal("E_REQUEST_INVALID", `the request is over ${REQUEST_LIMIT} bytes`, { v: null });
    const request = decodeRequest(bytes);
    const cache = cacheOf(env);
    return { schemaVersion: 1, ok: true, result: await readSources(request, { cache, session }) };
  } catch (error) {
    if (!(error instanceof Refusal)) throw error;
    return { schemaVersion: 1, ok: false, error: { code: error.code, message: error.message, details: error.details } };
  }
}

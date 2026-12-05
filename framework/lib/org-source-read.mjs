/**
 * The private `org-source-read` entry: the write-free source reader of `aw org check` (aweb-adyx.31), run by the
 * native executable through the bundle's guard (`framework/aweb-framework`), never by an operator. Its contract is
 * AW Tests' reader contract v8 (sha256 29e5512c…) and the private-entry section of the aw CLI design,
 * docs/design/aweb-cli.md §2.8.2 (at 88e7672c in the aweb repository).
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
import { isAbsolute, join, resolve } from "node:path";
import { parseStrictJson } from "./canonical-json.mjs";
import { PACKAGE_ID_RE, officialPackageCatalog } from "./package-catalog.mjs";
import { LOCK_FILE, bindRemote, readLockIfPresent, readPackageManifests } from "./packages.mjs";
import * as kernelRemote from "./remote.mjs";
import { createReadSession, defaultCacheRoot, parseRepoRef, remoteCacheDirOf, treeVerification } from "./remote.mjs";
import { packageRef } from "./resolve.mjs";
import { discoverPackageSouls } from "./workspace.mjs";

/** The request's version, which the result repeats. */
export const VERSION = 8;
/** The largest request read from stdin, in bytes (§2.8.2 part 5). */
export const REQUEST_LIMIT = 64 * 1024;
/** The most repository rows, and the most package rows, one request may hold (v4 §3). */
export const ROW_LIMIT = 64;
/** The bound of a returned path, a source and a lock path, in UTF-8 bytes (v8 §3). */
export const PATH_BYTES = 1024;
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
  const value = env.OATS_REMOTE_CACHE;
  if (typeof value === "string" && value && !isAbsolute(value)) {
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
  if (request.repositories.length) throw new Error("org-source-read: reading repositories is not built yet");
  const remoteOptions = { cacheDir: cache.root, session };
  const remote = bindRemote(kernelRemote, remoteOptions);
  const packages = [];
  const lock = lockOf(request.deployment);
  for (const row of request.packages) packages.push(await packageRow(row, lock, { remote, remoteOptions }));
  return { v: VERSION, cache, repositories: [], packages };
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
    if (error?.code === "E_LOCK_SCHEMA") return { state: "lock-invalid", file };
    throw error;
  }
}

/** One requested package's row (v3 §7.1; v8 §3 for field-bytes and its precedence). */
async function packageRow({ id, version }, lock, { remote, remoteOptions }) {
  const head = { id, version };
  if (lock.state === "no-deployment") return { ...head, status: "not-verified", why: "no-deployment" };
  if (lock.state !== "read") return { ...head, status: "not-verified", why: lock.state, lock: lock.file };
  const entry = Object.hasOwn(lock.lock.packages, id) ? lock.lock.packages[id] : null;
  if (!entry) return { ...head, status: "not-verified", why: "no-entry", lock: lock.file };
  if (entry.version !== version) return { ...head, status: "not-verified", why: "version-differs", lock: lock.file };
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
  const discovered = await discoverPackageSouls({ packages: { [id]: version } }, { lockfileVersion: lock.lock.lockfileVersion, packages: { [id]: entry } }, { remote: kernelRemote, remoteOptions });
  const definitions = new Map(discovered.souls.map((soul) => [soul.name, soul]));
  const capabilities = manifests.capabilities.map((c) => ({ name: c.name, dir: c.dir, private: c.manifest.private === true }));
  const souls = manifests.souls.map((soul) => ({ name: soul.name, path: soul.path, dir: soul.dir, resolutions: [] }));
  const problems = discovered.problems.map((p) => problemOf(p.code, p.path, p.message));
  const skipped = discovered.skipped.includes(id) || manifests.souls.some((soul) => !definitions.has(soul.name));
  return { ...head, status: "verified", pin, capabilities, souls, problems, souls_skipped: skipped };
}

/** A kernel refusal (a typed E_ code), as opposed to a defect. */
const isRefusal = (error) => typeof error?.code === "string" && /^E_[A-Z0-9_]+$/.test(error.code);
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

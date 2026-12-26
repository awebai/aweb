/** lib/keys-in-git.mjs — aweb keeps the keys it writes out of a person's commits: the agents' homes. The keys in
 *  every other place are the native client's (cli/go/aweb/internal/githome/keepout.go), which writes them.
 *
 *  An agent's home (agents/<soul>/instances/<name>) holds its private keys. It gets a `.gitignore` that names where
 *  they are, so Git takes none whether the organisation's directory is a repository already, becomes one later or
 *  is copied. Where it is one, whoever made it, the homes go into its `info/exclude` as well, which is this computer's
 *  alone: notes, mail and logs are not for a commit either; and so does what else the directory can hold of keys. Nothing is written into a directory that holds an identity: those are
 *  closed, and a released client refuses one with a name it does not know. */
import { spawnSync } from "node:child_process";
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, writeSync } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";

/** Where a home holds private keys, and the names that aweb gives them. */
const KEYS = ["/.aweb-standing-seat/", "/.aweb-permanent-grant/", "/.aweb-identity-*/", "/.aw/", "encryption-keys/", "credential-update.json", "*.key"];
const holdsKey = (path) => path.endsWith(".key") || path.endsWith("/credential-update.json") || path.includes("/encryption-keys/");

/** Add the lines of `wanted` that the file `path` does not have, at its end. A link is not followed. */
function addLines(path, wanted) {
  const fd = openSync(path, constants.O_RDWR | constants.O_CREAT | constants.O_APPEND | constants.O_NOFOLLOW, 0o644);
  try {
    if (!fstatSync(fd).isFile()) throw new Error(`${path} is not a file`);
    const held = readFileSync(fd, "utf8"), lines = new Set(held.split(/\r?\n/));
    const missing = wanted.filter((line) => !lines.has(line));
    if (missing.length) writeSync(fd, `${held && !held.endsWith("\n") ? "\n" : ""}${missing.join("\n")}\n`);
  } finally { closeSync(fd); }
}
const escaped = (path) => path.replace(/[\\*?[ ]/g, "\\$&");

const inRepository = (dir) => { for (let at = dir; ; at = dirname(at)) { if (lstatSync(join(at, ".git"), { throwIfNoEntry: false })) return true; if (dirname(at) === at) return false; } };
/** Git in `dir` with this user's settings (a folder they trust, their own ignore rules), whatever repository the
 *  environment names. → { ok, status, out, said } */
function git(dir, ...args) {
  const { GIT_DIR: _d, GIT_WORK_TREE: _w, GIT_INDEX_FILE: _i, GIT_COMMON_DIR: _c, GIT_OBJECT_DIRECTORY: _o, GIT_NAMESPACE: _n, GIT_PREFIX: _p, ...env } = process.env;
  const r = spawnSync("git", ["--no-optional-locks", "-c", "core.fsmonitor=false", "-C", dir, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: { ...env, LC_ALL: "C" }, timeout: 10_000, maxBuffer: 64 * 1024 * 1024 });
  return { ok: !r.error && r.status === 0, status: r.status, missing: r.error?.code === "ENOENT", out: r.stdout ?? "", said: String(r.error?.message ?? r.stderr ?? "").trim().split("\n")[0] };
}

/** Keep the agent's home `home` out of Git, and what its organisation's directory holds of keys. → `{ keys, notes }`: why
 *  Git would take the home's private keys, for which a spawn is refused before one is made, and why the rest; null each where it takes none. The keys are kept out by the
 *  home's own file, whatever the repository around it is like. */
export function keepHomeOut(home) {
  try { addLines(join(home, ".gitignore"), KEYS); }
  catch (e) { return { keys: `${join(home, ".gitignore")} could not be written (${e.message})`, notes: null }; }
  try { return { keys: null, notes: excludeFolder(home) }; }
  catch (e) { return { keys: null, notes: e.message }; }
}
/** What else the organisation's directory can hold of keys, by the names that aweb writes and no other, since a
 *  person's own file may end in .key too, and the agents' homes: the list that aweb writes into a
 *  history that it starts itself (cli/go/aweb/cmd/aweb/permanent_agent_declare.go keysInFolder). */
const FOLDER = ["/.aweb-founder/", ".aw/", "/agents/*/instances/", "signing.key", "grant-signing.key", "encryption-keys/", "credential-update.json"];
/** Have the repository around the organisation's directory of `home` leave FOLDER out, whoever made it. → why not, or null */
function excludeFolder(home) {
  const agents = dirname(dirname(dirname(resolve(home)))), organisation = dirname(agents);
  if (!inRepository(organisation)) return null;
  const at = git(organisation, "rev-parse", "--show-toplevel", "--git-path", "info/exclude");
  if (at.missing) return null; // Nobody commits here without it.
  if (!at.ok) return `Git can't read the repository around ${organisation} (${at.said})`;
  const [top, exclude] = at.out.split("\n"), below = relative(top, realpathSync(organisation));
  if (below === ".." || below.startsWith(`..${sep}`)) return null;
  // Below the repository's top each line holds from this directory on, and for nothing beside it.
  const from = below ? `/${below.split(sep).map(escaped).join("/")}` : "";
  const path = resolve(organisation, exclude);
  try {
    mkdirSync(dirname(path), { recursive: true });
    addLines(path, FOLDER.map((line) => (!from ? line : line.startsWith("/") ? `${from}${line}` : `${from}/**/${line}`)));
    return null;
  } catch (e) { return `${path} could not be written (${e.message})`; }
}
export const notesTaken = (home, why) => `Git could not be told to leave out the notes, mail and logs of ${basename(home)}, and other keys in the organization's directory: ${why}. The keys of ${basename(home)} stay out in any case`;

/** What the person has to know when Git tracks a private key of `home` already; null when it tracks none. */
export function trackedKeys(home) {
  if (!inRepository(home)) return null;
  const listed = git(home, "ls-files", "-z", "--full-name", "--", ".");
  const keys = listed.ok ? listed.out.split("\0").filter((path) => holdsKey(`/${path}`)) : [];
  if (!keys.length) return null;
  const name = basename(home), one = keys.length === 1;
  const untrack = `Take ${one ? "it" : "them"} out with git rm --cached and commit that.`;
  // A permanent agent's run: each start ends the grant of the one before.
  if (keys.every((path) => path.includes("/.aweb-permanent-grant/"))) return `Git has the key of a run of ${name}: ${keys.join(", ")}. ${untrack} The key in the commits so far ended with this start.`;
  return `Git has ${one ? "a private key" : `${keys.length} private keys`} of ${name}: ${keys.join(", ")}. Everybody who has this repository, or a copy of it, can act as ${name}. ` +
    `${untrack} The earlier commits still hold ${one ? "it" : "them"}, so ${name} needs new keys: read its waiting mail first, then retire it and start a new one.`;
}

/** Before a start of `home`, which may have been made by an earlier version: what is missing is written. The start goes
 *  on whatever comes of it, so nothing is thrown here: what could not be done is a warning. `keep` and `tracked` are the
 *  two parts, a test's to replace. → warnings */
export function keysAtStart(home, { keep = keepHomeOut, tracked = trackedKeys } = {}) {
  const name = basename(home), said = [];
  try {
    const { keys, notes } = keep(home);
    if (keys) said.push(`the private keys of ${name} could not be kept out of Git's commits: ${keys}. Until then don't commit ${home}`);
    if (notes) said.push(notesTaken(home, notes));
  } catch (e) { said.push(`whether Git's commits leave out the private keys of ${name} could not be looked at (${e?.message ?? e}). Until then don't commit ${home}`); }
  try { const keys = tracked(home); if (keys) said.push(keys); }
  catch (e) { said.push(`whether Git has a private key of ${name} could not be looked at (${e?.message ?? e})`); }
  return said;
}

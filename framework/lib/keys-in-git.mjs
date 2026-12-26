/** lib/keys-in-git.mjs — aweb keeps the keys it writes out of a person's commits: the agents' homes. The keys in
 *  every other place are the native client's (cli/go/aweb/internal/githome/keepout.go), which writes them.
 *
 *  An agent's home (agents/<soul>/instances/<name>) holds its private keys. It gets a `.gitignore` that names where
 *  they are, so Git takes none whether the organisation's directory is a repository already, becomes one later or
 *  is copied. Where it is one, the homes go into its `info/exclude` as well, which is this computer's alone: notes,
 *  mail and logs are not for a commit either. Nothing is written into a directory that holds an identity: those are
 *  closed, and a released client refuses one with a name it does not know. */
import { closeSync, constants, fstatSync, mkdirSync, openSync, readFileSync, writeSync } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { gitRead } from "./instance-git.mjs";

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

/** Keep the keys of the agent's home `home` out of Git. Throws when that cannot be done. */
export function keepKeysOut(home) {
  addLines(join(home, ".gitignore"), KEYS);
  const agents = dirname(dirname(dirname(resolve(home))));
  const at = gitRead(agents, ["rev-parse", "--show-toplevel", "--git-path", "info/exclude"]);
  if (!at.ok) return; // In no repository, or there is no Git here.
  const [top, exclude] = at.out.split("\n"), below = relative(top, agents);
  if (below === ".." || below.startsWith(`..${sep}`)) return;
  if (gitRead(agents, ["check-ignore", "-q", "--no-index", "--", dirname(home)]).ok) return;
  const path = resolve(agents, exclude);
  mkdirSync(dirname(path), { recursive: true });
  addLines(path, [`/${[...below.split(sep).filter(Boolean).map(escaped), "*", "instances"].join("/")}/`]);
}

/** What the person has to know when Git tracks a private key of `home` already; null when it tracks none. */
export function trackedKeys(home) {
  const listed = gitRead(home, ["ls-files", "-z", "--full-name", "--", "."]);
  const keys = listed.ok ? listed.out.split("\0").filter((path) => holdsKey(`/${path}`)) : [];
  if (!keys.length) return null;
  const name = basename(home), one = keys.length === 1;
  const untrack = `Take ${one ? "it" : "them"} out with git rm --cached and commit that.`;
  // A permanent agent's run: each start ends the grant of the one before.
  if (keys.every((path) => path.includes("/.aweb-permanent-grant/"))) return `Git has the key of a run of ${name}: ${keys.join(", ")}. ${untrack} The key in the commits so far ended with this start.`;
  return `Git has ${one ? "a private key" : `${keys.length} private keys`} of ${name}: ${keys.join(", ")}. Everybody who has this repository, or a copy of it, can act as ${name}. ` +
    `${untrack} The earlier commits still hold ${one ? "it" : "them"}, so ${name} needs new keys: read its waiting mail first, then retire it and start a new one.`;
}

/** Before a start of `home`, which may have been made by an earlier version: what is missing is written. → warnings */
export function keysAtStart(home) {
  const warnings = [];
  try { keepKeysOut(home); }
  catch (e) { warnings.push(`the private keys of ${basename(home)} could not be kept out of Git's commits: ${e.message}. Don't commit ${home}`); }
  const tracked = trackedKeys(home);
  if (tracked) warnings.push(tracked);
  return warnings;
}

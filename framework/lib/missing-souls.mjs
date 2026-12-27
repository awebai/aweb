/** lib/missing-souls.mjs — whether each soul that an organisation's teams list is where a start looks for it:
 *  `souls/<name>/soul.yaml` in a repository that the file lists, as committed (aweb-aeld.161). The refusal of a
 *  start says so (bin/oats.mjs), and so does `aweb org check` (lib/org-souls.mjs).
 *
 *  A repository in a folder of this computer is asked itself, with git, so nothing has to be fetched first; it is
 *  read and never changed. One online is read as the caller's discovery read it. A place that could not be read
 *  shows nothing to be missing. Nobody searches: beside the place that a start looks in, one other is looked at, the
 *  folder of the same name one level up, which is where people put it. */
import { lstatSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import { gitRead } from "./instance-git.mjs";
import { soulNameMatches } from "./instance-resolution.mjs";
import { ADMIN } from "./organisation.mjs";
import { readRemoteFile, remotePathExists } from "./remote.mjs";
import { shellWord } from "./shell-word.mjs";
import { memberNameOf } from "./teams.mjs";
import { readDeclaration } from "./workspace.mjs";

const lastOf = (reference) => reference.slice(reference.lastIndexOf("/") + 1);

/** Each soul that a team but ADMIN lists in `teams` (lib/organisation.mjs readOrganisation), in the file's order:
 *  `{ team, reference, soul, pointer, places }`, the reference as written, and the places that may hold it, as
 *  lib/organisation.mjs organisationWorkspace offers them. With `name`, only those that a start's `name` names, by the
 *  rule that finds a soul (soulNameMatches), and of their places only the ones it names. */
export function listedSouls(discovery, teams, name = undefined) {
  const workspace = discovery.workspace, members = new Map((discovery.members ?? []).map((m) => [memberNameOf(m.key), m]));
  const shipped = new Set(workspace.shipped ?? []);
  return teams.filter((t) => t.name !== ADMIN).flatMap((t) => t.souls.map((reference, i) => {
    const soul = lastOf(reference);
    const keys = reference !== soul ? [reference]
      : Object.keys(workspace.souls ?? {}).filter((key) => lastOf(key) === soul && workspace.souls[key].teams.includes(t.name));
    const places = keys.map((key) => key.slice(0, key.lastIndexOf("/"))).flatMap((from) => (members.has(from) ? [{ member: members.get(from) }]
      : reference !== soul || shipped.has(from) ? [{ package: from, shipped: shipped.has(from) }] : []));
    const named = name === undefined ? places
      : places.filter((p) => soulNameMatches(name, p.member ? { name: soul, repoKey: p.member.key } : { name: soul, package: p.package }));
    return { team: t.name, reference, soul, pointer: `/teams/${t.name}/souls/${i}`, places: named };
  })).filter((l) => name === undefined || l.places.length);
}

/** The listed soul with its `state`, or null when it is in place and valid:
 *  `missing`; `uncommitted`, its files are in the repository's own folder, and not in its last commit; `invalid`, with
 *  `problem`; `nowhere`, the file lists no repository that could hold it; or `unread`, a place that may hold it could
 *  not be read, and `repository` names it. `expected` is the file that a start looks for, a full path in a
 *  repository on this computer, else the path in the repository; `found`, or null, the same soul's folder one
 *  level up, to be moved. */
export async function outOfPlace(listed, discovery, { remoteOptions = {} } = {}) {
  const rows = [];
  for (const place of listed.places) {
    let row = place.member ? localPlace(place.member, listed.soul) : packagePlace(place, listed.soul, discovery);
    if (row === undefined) row = await onlinePlace(place.member, listed.soul, remoteOptions);
    if (row === null) return null;
    rows.push(row);
  }
  const first = (state) => rows.find((r) => r.state === state);
  // What a place nobody could read holds may be the very soul: then it is not known to be missing.
  const row = first("invalid") ?? first("unread") ?? first("uncommitted") ?? rows.find((r) => r.found) ?? rows[0];
  if (row.state === "missing" && listed.reference === listed.soul && !listed.places.some((p) => p.member)) return { ...listed, state: "nowhere" };
  return { ...listed, found: null, ...row };
}

/** A package's souls are those that the discovery read of it, aweb's own package included. `firstStart`: that one is
 *  not read because nothing was started here yet. */
function packagePlace({ package: id, shipped }, soul, discovery) {
  if ((discovery.packageSouls ?? []).some((s) => s.package === id && s.name === soul)) return null;
  const { unlocked = [], packages = [] } = discovery.soulsUnread ?? {};
  return { state: [...unlocked, ...packages].includes(id) ? "unread" : "missing", repository: `package ${id}`, expected: `souls/${soul}/soul.yaml`, firstStart: shipped && unlocked.includes(id) };
}

/** What is wrong with the soul.yaml `bytes`, or null. */
function problemOf(bytes, path, soul) {
  const read = readDeclaration("soul", bytes, { kind: "soul", path });
  if (read.problems) return read.problems.map((p) => `${p.path ? `${p.path}: ` : ""}${p.message}`).join("; ");
  return read.value.name === soul ? null : `its name is ${JSON.stringify(read.value.name)}, and its folder's is ${soul}`;
}
const at = (path) => { try { return lstatSync(path); } catch (e) { if (e.code === "ENOENT" || e.code === "ENOTDIR") return null; throw e; } };

/** undefined where the member is not a repository's own folder on this computer (another computer's path, a bare one,
 *  an address): it is read as one online is. */
function localPlace({ ref: repository }, soul) {
  if (!isAbsolute(repository ?? "")) return undefined;
  const top = gitRead(repository, ["rev-parse", "--is-inside-work-tree", "--show-prefix"]);
  const [inside, under] = top.out.split("\n");
  if (!top.ok || inside !== "true" || under) return undefined;
  const path = `souls/${soul}/soul.yaml`, folder = join(repository, "souls", soul), expected = join(folder, "soul.yaml"), near = join(repository, soul);
  const unread = { state: "unread", repository, expected };
  // Of HEAD: everything under souls/, a submodule too. A soul is taken by its declared name, from a folder of any name.
  const listing = gitRead(repository, ["ls-tree", "-r", "-t", "-z", "HEAD", "--", "souls"]);
  const entries = listing.out.split("\0").filter(Boolean).map((line) => { const [head, name] = line.split("\t"); return { file: /^100\d{3} blob /.test(head), name }; });
  const declaration = (name) => gitRead(repository, ["cat-file", "blob", `HEAD:${name}`]);
  let problem = null;
  if (!listing.ok) {
    // Without a commit yet there is nothing in HEAD; any other failure says nothing of what it holds.
    const state = gitRead(repository, ["status", "--porcelain=v2", "--branch", "--untracked-files=no"]);
    if (!state.ok || !state.out.startsWith("# branch.oid (initial)\n")) return unread;
  } else if (entries.some((e) => e.file && e.name === path)) {
    const blob = declaration(path);
    if (!blob.ok) return unread;
    problem = problemOf(Buffer.from(blob.out), expected, soul);
    if (!problem) return null;
  }
  for (const { name } of entries.filter((e) => e.file && e.name !== path && /^souls\/[^/]+\/soul\.yaml$/.test(e.name))) {
    const blob = declaration(name);
    if (!blob.ok) return unread;
    if (!problemOf(Buffer.from(blob.out), name, soul)) return null;
  }
  if (problem) return { state: "invalid", repository, expected, problem };
  try {
    if (at(expected)?.isFile()) return { state: "uncommitted", repository, expected };
    const same = !at(folder) && !entries.some((e) => e.name === `souls/${soul}`) && at(join(near, "AGENTS.md"))?.isFile() && at(join(near, "soul.yaml"))?.isFile() && !problemOf(readFileSync(join(near, "soul.yaml")), near, soul);
    return { state: "missing", repository, expected, found: same ? near : null };
  } catch { return unread; }
}

async function onlinePlace({ ref: repository, commit, confirmed, souls = [] }, soul, remoteOptions) {
  const expected = `souls/${soul}/soul.yaml`, unread = { state: "unread", repository, expected };
  if (!confirmed || !commit) return unread;
  // The discovery takes a soul by its declared name, from a folder of any name.
  if (souls.some((s) => s.name === soul)) return null;
  // The file's bytes; null when no regular file is there; else it could not be read.
  const file = async (path) => {
    try { return (await readRemoteFile(repository, commit, path, remoteOptions)).bytes; }
    catch (e) { if (e?.code === "E_REMOTE_PATH_MISSING" || (e?.code === "E_REMOTE_TREE_UNSAFE" && e.details?.why === "symlink")) return null; throw e; }
  };
  try {
    const bytes = await file(expected);
    if (bytes) { const problem = problemOf(bytes, expected, soul); return problem ? { state: "invalid", repository, expected, problem } : null; }
    const near = await remotePathExists(repository, commit, `souls/${soul}`, remoteOptions) ? null : await file(`${soul}/soul.yaml`);
    const same = near && await file(`${soul}/AGENTS.md`) && !problemOf(near, `${soul}/soul.yaml`, soul);
    return { state: "missing", repository, expected, found: same ? soul : null };
  } catch (e) {
    if (typeof e?.code === "string" && e.code.startsWith("E_")) return unread;
    throw e;
  }
}

/** What `aweb org check` says of a soul that is not in place, after the file's line (aweb b1e48708, e37c71e6). */
export function outOfPlaceLine({ team, reference, state, repository, expected, found, problem }) {
  if (state === "nowhere") return `${reference} is listed under ${team}, but aweb-org.yaml doesn't list a repository for it.`;
  const listed = `${reference} is listed under ${team}.`, online = isAbsolute(expected) ? "" : ` in ${repository}`;
  if (state === "uncommitted") return `${listed} Its files are in ${dirname(expected)}, but they haven't been committed.`;
  if (state === "invalid") return `${listed} ${expected}${online} isn't valid: ${problem}`;
  return found ? `${listed} Expected ${expected}${online} but found it at ${join(found, "soul.yaml")}.` : `${listed} Missing ${expected}${online}.`;
}

/** Why a start of a listed soul could not go on, and what puts it right; `command` is the start, to be tried again. */
export function outOfPlaceRefusal({ team, reference, soul, state, repository, expected, found, problem }, command) {
  const folder = expected && dirname(expected), online = expected && !isAbsolute(expected);
  const listed = `aweb couldn't start ${reference}. It's listed under ${team} in aweb-org.yaml`, start = `${listed}, but`;
  const again = `If aweb checked ${reference} and found no problems, try again:\n\n    ${command}`;
  const check = "run aweb org check in your organization's folder.";
  if (state === "nowhere") return `${start} the file doesn't say where to find it. Ask your aweb agent to add the repository that contains ${soul} to aweb-org.yaml. If ${soul} doesn't exist yet, ask the agent to create it first. Then ${check}\n\n${again}`;
  if (state === "unread") return `${listed}. aweb couldn't read this repository to check for its files:\n\n    ${repository}\n\nMake sure you can open it on this computer, then try again:\n\n    ${command}`;
  if (state === "invalid") return `${start} this file${online ? ` in ${repository}` : ""} isn't valid:\n\n    ${expected}\n    ${problem}\n\nFix the error in soul.yaml and commit the change. Then ${check}\n\n${again}`;
  if (state === "uncommitted") return `${listed}. The files for ${soul} are in ${folder}, but they haven't been committed. Commit them in ${repository}, then ${check}\n\n${again}`;
  const missing = `${start} this file is missing${online ? ` in ${repository}` : ""}:\n\n    ${expected}`;
  if (!found) return `${missing}\n\nAsk your aweb agent to create ${soul} in ${folder}${online ? ` of ${repository}` : ""} and commit it. Then ${check}\n\n${again}`;
  return `${missing}\n\nMove the whole ${soul} folder\n  from ${found}\n    to ${folder}\n\nCommit the move in ${repository}. Then, in your organization's folder, run:\n\n    aweb org check\n\n${again}`;
}

/** The command `aweb spawn` with `args` as they were given after `aweb`, each a shell word. */
export const spawnAgain = (args) => `aweb spawn ${args.slice(1).filter((a) => a !== "--json").map(shellWord).join(" ")}`;

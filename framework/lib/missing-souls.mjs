/** lib/missing-souls.mjs — the souls that an organisation's teams list and that are not where a start looks for
 *  them: `souls/<name>/soul.yaml` in a repository that the file lists, as committed (aweb-aeld.161). The refusal of
 *  a start says so (bin/oats.mjs), and so does `aweb org check` (lib/org-souls.mjs).
 *
 *  A repository on this computer is asked itself, with git, so nothing has to be fetched first; it is read and
 *  never changed. One online is read as the caller's discovery read it: where that could not be, the soul is
 *  not known to be missing, and the answer names the place. Nobody searches: beside the place that a start looks
 *  in, one other is looked at, the folder of the same name one level up, which is where people put it. */
import { existsSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import { gitRead } from "./instance-git.mjs";
import { ADMIN } from "./organisation.mjs";
import { listRemoteFiles } from "./remote.mjs";
import { shellWord } from "./shell-word.mjs";
import { memberNameOf, teamKeyOf } from "./teams.mjs";
import { PKG_ROOT } from "./version.mjs";

const FILES = ["soul.yaml", "AGENTS.md"];
const namesIt = (text, soul) => new RegExp(`^name:\\s*["']?${soul.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["']?\\s*(#.*)?$`, "m").test(text);

/** → for each listed soul that no place of its team has, in the file's order:
 *  `{ team, soul, state, repository, expected, found }`. `state` is `missing`; `uncommitted`: its files are in place
 *  in the repository's own folder, and not in its last commit; or `unread`: the only places it may be in could not be
 *  read, and `repository` names them. `expected` is the file that a start looks for, a full path in a repository on
 *  this computer, else the path in the repository; `found`, or null, the same soul's folder one level up, to be moved. */
export async function missingSouls(discovery, { remoteOptions = {} } = {}) {
  const workspace = discovery?.workspace ?? {}, shipped = new Set(workspace.shipped ?? []);
  const offered = new Set();
  for (const m of discovery?.members ?? []) if (m.confirmed) for (const s of m.souls ?? []) offered.add(teamKeyOf({ ...s, repoKey: m.key }));
  for (const s of discovery?.packageSouls ?? []) offered.add(teamKeyOf(s));
  const unreadPackages = new Set([...(discovery?.soulsUnread?.unlocked ?? []), ...(discovery?.soulsUnread?.packages ?? [])]);
  const members = new Map((discovery?.members ?? []).map((m) => [memberNameOf(m.key), m]));
  const lists = new Map();
  for (const [key, offer] of Object.entries(workspace.souls ?? {})) {
    const at = key.lastIndexOf("/"), soul = key.slice(at + 1);
    for (const team of offer?.teams ?? []) {
      if (team === ADMIN) continue;
      const id = JSON.stringify([team, soul]);
      lists.set(id, [...(lists.get(id) ?? []), key]);
    }
  }
  const answer = [];
  for (const [id, keys] of lists) {
    const [team, soul] = JSON.parse(id), looked = [], unread = [];
    let there = keys.some((key) => offered.has(key));
    for (const key of there ? [] : keys) {
      const from = key.slice(0, key.lastIndexOf("/")), member = members.get(from);
      if (shipped.has(from)) there ||= existsSync(join(PKG_ROOT, "oats-package", "souls", soul, "soul.yaml"));
      else if (member) {
        const place = (isAbsolute(member.ref ?? "") && localPlace(member.ref, soul)) || await onlinePlace(member, soul, remoteOptions);
        if (place === "there") there = true;
        else if (place === "unread") unread.push(member.ref ?? member.key);
        else looked.push(place);
      } else if (unreadPackages.has(from)) unread.push(`package ${from}`);
    }
    if (there) continue;
    const best = looked.find((p) => p.state === "uncommitted") ?? looked.find((p) => p.found) ?? (unread.length ? null : looked[0]);
    if (best) answer.push({ team, soul, ...best });
    else if (unread.length) answer.push({ team, soul, state: "unread", repository: unread.join(", "), expected: `souls/${soul}/soul.yaml`, found: null });
  }
  return answer;
}

/** A soul.yaml that is there and is not valid is there: what is wrong with it is said by who reads it. null where
 *  `repository` is not a repository's own folder on this computer (another computer's path, a bare one): it is read
 *  as one online is. */
function localPlace(repository, soul) {
  const top = gitRead(repository, ["rev-parse", "--is-inside-work-tree", "--show-prefix"]);
  const [inside, under] = top.out.split("\n");
  if (!top.ok || inside !== "true" || under) return null;
  const folder = join(repository, "souls", soul), expected = join(folder, "soul.yaml");
  if (gitRead(repository, ["cat-file", "-e", `HEAD:souls/${soul}/soul.yaml`]).ok) return "there";
  if (existsSync(expected)) return { state: "uncommitted", repository, expected, found: null };
  const near = join(repository, soul);
  let same = false;
  try { same = !existsSync(folder) && FILES.every((f) => existsSync(join(near, f))) && namesIt(readFileSync(join(near, "soul.yaml"), "utf8"), soul); } catch { /* not a soul's folder */ }
  return { state: "missing", repository, expected, found: same ? near : null };
}

async function onlinePlace(member, soul, remoteOptions) {
  if (!member.confirmed || !member.commit) return "unread";
  const has = async (dir) => new Set((await listRemoteFiles(member.ref, member.commit, dir, { ...remoteOptions, limit: 200 })).files.map((f) => f.path));
  try {
    const at = await has(`souls/${soul}`);
    if (at.has("soul.yaml")) return "there";
    const near = at.size ? new Set() : await has(soul);
    return { state: "missing", repository: member.ref, expected: `souls/${soul}/soul.yaml`, found: FILES.every((f) => near.has(f)) ? soul : null };
  } catch { return "unread"; }
}

/** What `aweb org check` says of a soul that is not in place, after the file's line (aweb b1e48708). */
export function missingSoulLine({ team, soul, state, repository, expected, found }) {
  const listed = `${soul} is listed under ${team}.`;
  if (state === "uncommitted") return `${listed} Its files are in ${dirname(expected)}, but they haven't been committed.`;
  const at = isAbsolute(expected) ? "" : ` in ${repository}`;
  return found ? `${listed} Expected ${expected}${at} but found it at ${join(found, "soul.yaml")}.` : `${listed} Missing ${expected}${at}.`;
}

/** Why a start of a listed soul could not go on, and what puts it right; `command` is the start, to be tried again. */
export function missingSoulRefusal({ team, soul, state, repository, expected, found }, command) {
  const folder = dirname(expected), online = !isAbsolute(expected);
  const listed = `aweb couldn't start ${soul}. It's listed under ${team} in aweb-org.yaml`, start = `${listed}, but`;
  const again = `If the check passes, try again:\n\n    ${command}`;
  const check = "run aweb org check in your organization's folder.";
  if (state === "unread") return `${start} aweb couldn't read ${repository}, where it may be. Check that this computer can read it, then try again:\n\n    ${command}`;
  if (state === "uncommitted") return `${listed}. The files for ${soul} are in ${folder}, but they haven't been committed. Commit them in ${repository}, then ${check}\n\n${again}`;
  const missing = `${start} this file is missing${online ? ` in ${repository}` : ""}:\n\n    ${expected}`;
  if (!found) return `${missing}\n\nAsk your aweb agent to create ${soul} in ${folder}${online ? ` of ${repository}` : ""} and commit it. Then ${check}\n\n${again}`;
  return `${missing}\n\nMove the whole ${soul} folder\n  from ${found}\n    to ${folder}\n\nCommit the move in ${repository}. Then, in your organization's folder, run:\n\n    aweb org check\n\n${again}`;
}

/** The command `aweb spawn` with `args` as they were given after `aweb`, each a shell word. */
export const spawnAgain = (args) => `aweb spawn ${args.slice(1).filter((a) => a !== "--json").map(shellWord).join(" ")}`;

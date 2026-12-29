/**
 * What `awork` reads from a clone of a product's repository: the exact lines of a file at a commit
 * that everybody can open, and whether these lines are still there. It never writes and never
 * fetches: the clone knows as much as its last `git fetch`.
 */
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { RefusedWithWays, WorkError } from './client.ts';
import { notPlain } from './plain.ts';

/** A Snap is the exact part, not the file. */
const MAX_LINES = 40;
export const MAX_CHARS = 4000;
/** With fewer letters and digits than this, the same lines stand in many places and prove nothing. */
const MIN_WORDS = 12;

export interface Clone {
  folder: string;
  /** `owner/name`, as an Area lists it. */
  repository: string;
  remote: string;
}

export interface Lines {
  text: string;
  place: string;
  /** The full commit. */
  version: string;
}

function git(folder: string, args: readonly string[]): string | null {
  try {
    // In a clone that holds only a part of the files, git would fetch the one that is asked.
    const env = { ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_OPTIONAL_LOCKS: '0' };
    return execFileSync('git', ['-C', folder, ...args], { encoding: 'utf8', env, stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 64 * 1024 * 1024 });
  } catch {
    return null;
  }
}

/** `owner/name` of the address of a remote on github.com, or null: the same name on another host is another repository. */
export function repositoryOf(address: string): string | null {
  return /^(?:(?:https|ssh|git):\/\/(?:[^@/\s?#\\]+@)?github\.com(?::\d+)?\/|(?:[^@/:\s]+@)?github\.com:)([^/:\s]+\/[^/\s]+?)(?:\.git)?\/?$/i.exec(address.trim())?.[1] ?? null;
}

/** A file with such a name can hold secrets, also when it is committed. The name of its folder says nothing. */
const SECRETS = /^(?:\.env(?!\.(?:example|sample|template)$)(?:\..*)?|.*\.env|.*\.(?:pem|key|p12|pfx|jks|keystore)|id_(?:rsa|dsa|ecdsa|ed25519)|\.netrc|\.npmrc|\.pgpass|(?:credentials|secrets?)(?:\.(?:json|ya?ml|toml|ini|txt))?)$/i;

/** The clone in this folder, when one of its remotes is one of these repositories. */
export function findClone(folder: string, repositories: readonly string[]): Clone | null {
  const wanted = new Map(repositories.map((r) => [r.toLowerCase(), r]));
  for (const line of (git(folder, ['remote', '-v']) ?? '').split('\n')) {
    const [remote, address, use] = line.split(/\s+/);
    // The address to push to can be a fork.
    const repository = remote && address && use === '(fetch)' ? wanted.get(repositoryOf(address)?.toLowerCase() ?? '') : undefined;
    if (remote && repository) return { folder, repository, remote };
  }
  return null;
}

export function cloneOrRefuse(label: string, folder: string, repositories: readonly string[]): Clone {
  const clone = findClone(folder, repositories);
  if (clone) return clone;
  throw new RefusedWithWays([
    `awork ${label}: this folder is no clone of ${repositories.join(' or ') || 'a repository of an Area'}.`,
    'Run it in one, or name one: --clone <folder>. Its remote must be on github.com, by an address like https://github.com/<owner>/<name> or git@github.com:<owner>/<name>.',
  ]);
}

/** The commit that `at` names, or the newest one of the default branch that this clone knows. */
export function commitOf(clone: Clone, at?: string): string | null {
  const branches = `refs/remotes/${clone.remote}`;
  const head = git(clone.folder, ['symbolic-ref', '--quiet', `${branches}/HEAD`])?.trim();
  const names = at === undefined ? [head, `${branches}/main`, `${branches}/master`] : at === 'HEAD' ? [at] : [`${branches}/${at}`, `refs/remotes/${at}`, at];
  for (const name of names) {
    const commit = name && git(clone.folder, ['rev-parse', '--verify', '--quiet', '--end-of-options', `${name}^{commit}`])?.trim();
    if (commit) return commit;
  }
  return null;
}

/** A commit that only this clone has proves nothing to another person. */
function isPublished(clone: Clone, commit: string): boolean {
  return Boolean(git(clone.folder, ['branch', '-r', '--contains', commit, '--format=%(refname)', '--list', `${clone.remote}/*`])?.trim());
}

const endings = (text: string): string => text.replaceAll('\r\n', '\n');

/** What a file holds at a commit. `gone`: no file of that name. `not here`: this clone does not hold its text. */
function fileAt(clone: Clone, commit: string, file: string): { text: string } | 'gone' | 'not here' {
  const entry = git(clone.folder, ['--literal-pathspecs', 'ls-tree', '-z', '--full-tree', commit, '--', file]);
  if (entry === null) return 'not here';
  const [, blob, name] = /^100\d+ blob ([0-9a-f]+)\t([^\0]*)/.exec(entry) ?? [];
  if (!blob || name !== file) return 'gone';
  const text = git(clone.folder, ['cat-file', 'blob', blob]);
  return text === null ? 'not here' : { text: endings(text) };
}

/** A path from the top of the repository, as git names it. */
export function pathInRepository(label: string, raw: string): string {
  const file = path.posix.normalize(raw.trim());
  if (path.posix.isAbsolute(file) || file === '.' || file.startsWith('..')) {
    throw new WorkError(`awork ${label}: --file is a path from the top of the repository, like docs/README.md.`);
  }
  if (SECRETS.test(path.posix.basename(file))) throw new WorkError(`awork ${label}: ${file} is a file that can hold secrets. A Snap takes no line of it.`);
  return file;
}

/** The lines `12`, `12-14` of a file at a commit. */
export function readLines(label: string, clone: Clone, file: string, lines: string, at?: string): Lines {
  const refuse = (why: string): never => {
    throw new WorkError(`awork ${label}: ${why}`);
  };
  const range = /^(\d{1,6})(?:-(\d{1,6}))?$/.exec(lines.trim());
  const from = Number(range?.[1] ?? 0);
  const to = Number(range?.[2] ?? from);
  if (from < 1 || to < from) refuse('--lines is a number or two, like 12 or 12-14.');
  if (to - from >= MAX_LINES) refuse(`a Snap is the exact part: at most ${MAX_LINES} lines.`);
  const version = commitOf(clone, at) ?? refuse(`this clone does not know the commit ${at ?? 'of the default branch'}: git fetch ${clone.remote}`);
  if (!isPublished(clone, version)) refuse(`the commit ${version.slice(0, 12)} is on no branch of ${clone.repository} that this clone knows: nobody else could open it.`);
  const found = fileAt(clone, version, file);
  if (found === 'gone') return refuse(`${file} is no file of ${clone.repository} at ${version.slice(0, 12)}.`);
  if (found === 'not here') return refuse(`this clone does not hold the text of ${file} at ${version.slice(0, 12)}: open the file with git one time.`);
  const all = found.text.split('\n');
  if (all.at(-1) === '') all.pop();
  if (to > all.length) refuse(`${file} has ${all.length} lines at ${version.slice(0, 12)}.`);
  const text = all.slice(from - 1, to).join('\n');
  if (text.length > MAX_CHARS) refuse(`a Snap is the exact part: at most ${MAX_CHARS} characters.`);
  if ((text.match(/[\p{L}\p{N}]/gu) ?? []).length < MIN_WORDS) refuse('these lines are too short to prove something: take the lines around them too.');
  const wrong = notPlain(text, 'more lines');
  if (wrong) refuse(`this part of ${file} ${wrong}, or take other lines.`);
  return { text, place: from === to ? `line ${from}` : `lines ${from}-${to}`, version };
}

/** Whether the exact lines of a Snap still stand in the file, wherever in it; null when this clone cannot tell. */
export function stillThere(clone: Clone, commit: string, file: string, text: string): boolean | null {
  const now = fileAt(clone, commit, file);
  if (now === 'not here') return null;
  return now !== 'gone' && `\n${now.text}\n`.includes(`\n${endings(text)}\n`);
}

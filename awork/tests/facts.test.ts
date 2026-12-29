/**
 * What is known of a product: a Fact always stands on a Snap, the Snap is copied from a commit that
 * everybody can open, and a Fact whose lines are gone is shown as one to check. The repository here
 * is a small one of its own, in a folder that goes at the end.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { WorkClient, type Params } from '../cli/src/client.ts';
import { repositoryOf } from '../cli/src/clone.ts';
import { awork, must, printed, rows, unique } from './base.ts';

const folder = mkdtempSync(path.join(tmpdir(), 'awork-clone-'));
afterAll(() => rmSync(folder, { recursive: true, force: true }));

const git = (...args: string[]): string =>
  execFileSync('git', ['-C', folder, '-c', 'user.name=Ana', '-c', 'user.email=ana@example.com', ...args], { encoding: 'utf8', env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null' }, stdio: ['ignore', 'pipe', 'ignore'] }).trim();

/** A commit that the remote's main has too, when `published`. */
function commit(files: Record<string, string>, published = true): string {
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(folder, name)), { recursive: true });
    writeFileSync(path.join(folder, name), text);
  }
  git('add', '-A');
  git('commit', '-q', '--no-verify', '-m', 'x');
  if (published) git('update-ref', 'refs/remotes/origin/main', 'HEAD');
  return git('rev-parse', 'HEAD');
}

const LINE = 'The string holds up to forty kilos.';
git('init', '-q', '-b', 'main');
git('remote', 'add', 'origin', 'https://github.com/example/kite.git');
const CODE = 'func hold(kilos int) bool {\n\tif kilos > 40 {\n\t\treturn false // too heavy\n\t}\n\treturn true\n}\n';
const first = commit({ 'string.md': `# The string\n\n${LINE}\nIt is red.\n`, 'short.md': 'a\nb\n', 'src/hold.go': CODE, 'src/more.go': CODE, 'escape.md': 'It is \u001b[31mred\u001b[0m, and not blue.\n' });

const at = ['--clone', folder];
const proof = ['--file', 'string.md', '--lines', '3', ...at];
const write = (name: string, params: Params): Promise<unknown> =>
  new WorkClient({ url: process.env.AWORK_TEST_URL!, graph: 'work', token: 'dev-ana', branch: 'main', timeoutMs: 15_000 }).invokeMutation(name, params);

async function newPart(): Promise<string> {
  return (await must('ana', ['part', 'add', unique('Part'), '--area', 'kite', '--does', 'it holds the kite'])).json.slug;
}
async function newFact(part: string, ...more: string[]): Promise<string> {
  return (await must('ben', ['fact', 'add', unique('A fact'), '--about', part, ...proof, ...more])).json.slug;
}
const state = async (fact: string, ...more: string[]): Promise<string> => (await must('cora', ['fact', fact, ...at, ...more])).json.state;

describe('the server alone', () => {
  it('takes no Fact without its Snap or its Part, and no Snap without its Source', async () => {
    const part = await newPart();
    const fact = await newFact(part);
    const snap = (await must('ana', ['fact', fact])).json.snaps[0].slug;
    const a = unique('fact').replaceAll(' ', '-');
    const good = { slug: a, name: a, part, snap, person: 'per-ana' };
    for (const wrong of [{ part: 'part-none' }, { snap: 'snap-none' }, { person: 'per-none' }]) {
      await expect(write('add_fact', { ...good, ...wrong })).rejects.toThrow(/none/);
    }
    await expect(write('add_snap', { slug: a, text: 'x', place: 'line 1', version: 'y', source: 'src-none' })).rejects.toThrow(/none/);
    expect(await rows('fact', { slug: a })).toEqual([]);
    expect(await rows('snap', { slug: a })).toEqual([]);
    await write('add_fact', good);
    expect(await rows('fact', { slug: a })).toHaveLength(1);
  });
});

describe('the server alone, for ever', () => {
  it('takes a Snap with no place, and no Snap and no Fact with a text that is empty', async () => {
    const part = await newPart();
    const { json } = await must('ana', ['fact', await newFact(part)]);
    const [{ slug: snap, source }] = json.snaps;
    for (const empty of ['', ' \n\t']) {
      const a = unique('empty').replaceAll(' ', '-');
      const good = { slug: a, text: 'x', place: 'line 1', version: 'y', source };
      await expect(write('add_snap', { ...good, text: empty })).rejects.toThrow();
      await expect(write('add_fact', { slug: a, name: empty, part, snap, person: 'per-ana' })).rejects.toThrow();
      await write('add_snap', { ...good, place: null });
      expect((await rows<{ place?: string | null }>('snap', { slug: a }))[0]!.place ?? null).toBeNull();
    }
  });
});

describe('the clone', () => {
  it('is known by where it fetches from, not by where it pushes to', async () => {
    const part = await newPart();
    git('remote', 'set-url', 'origin', 'https://github.com/fox/kite.git');
    git('remote', 'set-url', '--push', 'origin', 'https://github.com/example/kite.git');
    const ran = await awork('ben', ['fact', 'add', unique('A fact'), '--about', part, ...proof]);
    git('config', '--unset', 'remote.origin.pushurl');
    git('remote', 'set-url', 'origin', 'https://github.com/example/kite.git');
    expect([ran.code, ran.out]).toEqual([1, expect.stringContaining('no clone of example/kite')]);
  });

  it('looks at the branch of the repository, also when a tag has its name', async () => {
    git('tag', 'origin/main', first);
    const newer = commit({ 'tagged.md': 'This line came after the tag.\n' });
    const { json } = await must('ben', ['fact', 'add', unique('A fact'), '--about', await newPart(), '--file', 'tagged.md', '--lines', '1', '--at', 'origin/main', ...at]);
    git('tag', '-d', 'origin/main');
    expect(json.snap.version).toBe(newer);
  });
});

it('--at HEAD is the commit that is checked out, not the default branch', async () => {
  commit({ 'topic.md': 'This line is on the topic branch.\n' }, false);
  git('update-ref', 'refs/remotes/origin/topic', 'HEAD');
  git('symbolic-ref', 'refs/remotes/origin/HEAD', 'refs/remotes/origin/main');
  const { json } = await must('ben', ['fact', 'add', unique('A fact'), '--about', await newPart(), '--file', 'topic.md', '--lines', '1', '--at', 'HEAD', ...at]);
  git('symbolic-ref', '-d', 'refs/remotes/origin/HEAD');
  git('update-ref', 'refs/remotes/origin/main', 'HEAD');
  expect(json.snap.version).toBe(git('rev-parse', 'HEAD'));
});

describe('the parts', () => {
  it('say which part uses which, from both sides', async () => {
    const [kite, string] = [await newPart(), await newPart()];
    await must('ana', ['part', 'uses', kite, string, '--how', 'to stay up']);
    expect(await printed('ben', ['part', kite])).toContain(`uses: ${string} (to stay up)`);
    expect(await printed('ben', ['part', string])).toContain(`used by: ${kite} (to stay up)`);
    expect((await awork('ben', ['part', 'uses', kite, string])).code).toBe(1);
    await must('ben', ['part', 'uses', kite, string, '--no-more']);
    expect((await must('ben', ['part', kite])).json.uses).toEqual([]);
    expect((await awork('ben', ['part', 'uses', kite, kite])).code).toBe(1);
  });

  it('go out of the list when they are gone, and can come back', async () => {
    const part = await newPart();
    const listed = async () => (await must('ana', ['parts', '--area', 'kite'])).json.parts.some((p: { slug: string }) => p.slug === part);
    expect(await listed()).toBe(true);
    await must('ana', ['part', 'set', part, '--gone', 'yes']);
    expect(await listed()).toBe(false);
    await must('ana', ['part', 'set', part, '--gone', 'no']);
    expect(await listed()).toBe(true);
  });

  it('show the ideas about them', async () => {
    const part = await newPart();
    const idea = (await must('ana', ['idea', 'add', '--area', 'kite', unique('Idea'), '--where', 'a test'])).json.slug;
    await must('ana', ['part', 'note', part, idea]);
    await must('ana', ['part', 'note', part, idea]);
    expect((await must('ben', ['part', part])).json.notes.map((n: { slug: string }) => n.slug)).toEqual([idea]);
  });
});

describe('a new fact', () => {
  it('has the exact lines, their file, their place and their full commit', async () => {
    const part = await newPart();
    const { json } = await must('ben', ['fact', 'add', unique('A fact'), '--about', part, ...proof]);
    expect(json.snap).toMatchObject({ text: LINE, place: 'line 3', version: git('rev-parse', 'refs/remotes/origin/main'), path: 'string.md', repository: 'example/kite' });
    const shown = await printed('ana', ['fact', json.slug]);
    expect(shown).toContain(`| ${LINE}`);
    expect(shown).toContain('added by: per-ben');
  });

  it.each([['more than one line', '1-3'], ['one line that starts with a tab', '3']])('keeps %s as they are, and holds', async (_, lines) => {
    const part = await newPart();
    const { json } = await must('ben', ['fact', 'add', unique('A fact'), '--about', part, '--file', 'src/hold.go', '--lines', lines, ...at]);
    const [from, to = from] = lines.split('-').map(Number);
    expect(json.snap.text).toBe(CODE.split('\n').slice(from! - 1, to).join('\n'));
    expect(await state(json.slug)).toBe('holds');
  });

  it('says which Part is missing when the link of the second one fails, and takes it later', async () => {
    const [one, two] = [await newPart(), await newPart()];
    const real = globalThis.fetch;
    globalThis.fetch = async (input, init) => (String(input).includes('link_fact_about_part') ? new Response('{"error":"no"}', { status: 409 }) : real(input, init));
    const ran = await awork('ben', ['fact', 'add', unique('A fact'), '--about', one, '--about', two, ...proof]).finally(() => (globalThis.fetch = real));
    const fact = /added (fact-\S+) about/.exec(ran.out)?.[1];
    expect([ran.code, ran.out]).toEqual([1, expect.stringContaining(`about ${one}`)]);
    await must('ben', ['fact', 'about', fact!, two]);
    expect((await must('ben', ['part', two])).json.facts.map((f: { slug: string }) => f.slug)).toEqual([fact]);
  });

  it('does not take a private key or the key of the caller, in any of its words', async () => {
    const [one, two] = [await newPart(), await newPart()];
    const key = ['-----BEGIN OPENSSH ', 'PRIVATE KEY-----'].join('');
    for (const words of [key, 'dev-ana']) {
      for (const args of [['part', 'uses', one, two, '--how', words], ['part', 'set', one, '--does', words], ['fact', 'add', words, '--about', one, ...proof]]) {
        const ran = await awork('ana', args);
        expect([ran.code, ran.out]).toEqual([1, expect.stringContaining('refused')]);
      }
    }
  });

  it('shares its Snap with another fact that the same lines prove', async () => {
    const part = await newPart();
    const facts = [await newFact(part), await newFact(part)];
    const snaps = await Promise.all(facts.map(async (f) => (await must('ana', ['fact', f])).json.snaps[0].slug));
    expect(new Set(snaps).size).toBe(1);
    expect((await must('ana', ['snap', snaps[0]])).json.proves).toEqual(expect.arrayContaining(facts));
  });

  it.each([
    ['a file that is not there', ['--file', 'none.md', '--lines', '1'], 'is no file of example/kite'],
    ['a folder', ['--file', 'src', '--lines', '1-2'], 'is no file of example/kite'],
    ['a folder with its slash', ['--file', 'src/', '--lines', '1-2'], 'is no file of example/kite'],
    ['a character that does not show', ['--file', 'escape.md', '--lines', '1'], 'does not show (U+001B'],
    ['too many words of a person', ['--said', 'a '.repeat(3000), '--where', 'our call', '--on', '2026-01-15'], 'at most 4000 characters'],
    ['lines after the end', ['--file', 'string.md', '--lines', '3-9'], 'has 4 lines'],
    ['lines that prove nothing', ['--file', 'short.md', '--lines', '1-2'], 'too short'],
    ['a path out of the repository', ['--file', '../string.md', '--lines', '1'], 'from the top of the repository'],
    ['a commit that nobody knows', ['--file', 'string.md', '--lines', '3', '--at', 'nowhere'], 'does not know the commit nowhere'],
    ['an option of git as a commit', ['--file', 'string.md', '--lines', '3', '--at=--all'], 'does not know the commit'],
  ])('is refused with %s, and nothing is written', async (_, wrong, words) => {
    const part = await newPart();
    const ran = await awork('ben', ['fact', 'add', unique('A fact'), '--about', part, ...wrong, ...(wrong.includes('--said') ? [] : at)]);
    expect([ran.code, ran.out]).toEqual([1, expect.stringContaining(words)]);
    expect((await must('ben', ['part', part])).json.facts).toEqual([]);
  });

  it('is refused with a commit that only this clone has', async () => {
    const own = commit({ 'own.md': 'Nobody else can open this line.\n' }, false);
    const ran = await awork('ben', ['fact', 'add', unique('A fact'), '--about', await newPart(), '--file', 'own.md', '--lines', '1', '--at', own, ...at]);
    git('reset', '-q', '--hard', 'refs/remotes/origin/main');
    expect([ran.code, ran.out]).toEqual([1, expect.stringContaining('nobody else could open it')]);
  });

  it('is refused in a folder that is no clone of the product', async () => {
    const ran = await awork('ben', ['fact', 'add', unique('A fact'), '--about', await newPart(), '--file', 'string.md', '--lines', '3', '--clone', '/']);
    expect([ran.code, ran.out]).toEqual([1, expect.stringContaining('no clone of example/kite')]);
  });

  it('is refused when the same sentence is there', async () => {
    const part = await newPart();
    const name = unique('The same');
    await must('ana', ['fact', 'add', name, '--about', part, ...proof]);
    expect((await awork('ben', ['fact', 'add', name.toUpperCase(), '--about', part, ...proof])).code).toBe(1);
  });

  it('can stand on the words of the person whose key it is, and on no other words', async () => {
    const part = await newPart();
    const said = ['--said', 'It flew on Monday, I saw it.', '--where', 'our call', '--on', '2026-01-15'];
    const { json } = await must('ben', ['fact', 'add', unique('A fact'), '--about', part, ...said]);
    expect((await must('ana', ['snap', json.snap.slug])).json.said_by).toBe('per-ben');
    expect(await state(json.slug)).toBe('said');
    expect(json.snap.place ?? null).toBeNull();
    expect(await printed('ana', ['fact', json.slug])).toContain('our call, words of per-ben, on 2026-01-15');
    expect((await awork('ben', ['fact', 'add', unique('A fact'), '--about', part, ...said, ...proof])).code).toBe(2);
    expect((await awork('ben', ['fact', 'add', unique('A fact'), '--about', part])).code).toBe(2);
  });
});

it('words that nobody can date say so, and give the day when they went in', async () => {
  const said = ['--said', 'The tail was red once.', '--where', 'our call', '--on', 'unknown'];
  const { json } = await must('ben', ['fact', 'add', unique('A fact'), '--about', await newPart(), ...said]);
  expect(json.snap.version).toMatch(/^added \d{4}-\d\d-\d\d$/);
  expect(await printed('ana', ['fact', json.slug])).toContain(`our call, words of per-ben, day not known, ${json.snap.version}`);
});

describe('when the code changes', () => {
  it('a fact is one to check only when its lines are gone, until somebody looked', async () => {
    const part = await newPart();
    const fact = await newFact(part);
    const toCheck = async () => (await must('ana', ['facts', '--part', part, '--to-check', ...at])).json.facts.map((f: { slug: string }) => f.slug);
    commit({ 'string.md': `# The string\n\nA new line above.\n\n${LINE}\nIt is blue.\n` });
    expect([await state(fact), await toCheck()]).toEqual(['holds', []]);
    commit({ 'string.md': '# The string\n\nThe string holds up to fifty kilos.\n' });
    expect([await state(fact), await toCheck()]).toEqual(['to check', [fact]]);
    expect(await printed('ana', ['part', part, ...at])).toContain('TO CHECK');
    // The same fact at the commit where its lines were.
    expect(await state(fact, '--at', first)).toBe('holds');

    await must('cora', ['fact', 'still', fact, ...proof]);
    expect([await state(fact), await toCheck()]).toEqual(['holds', []]);
    expect((await must('ana', ['fact', fact])).json.snaps).toHaveLength(2);
    expect((await awork('cora', ['fact', 'still', fact, ...proof])).code).toBe(1);
  });

  it('the newest Snap says it, not an older one that still stands', async () => {
    const [part, name] = [await newPart(), unique('The colour')];
    commit({ 'colour.md': '# The colour of the string\n\nThe string is red all over.\n' });
    const { json } = await must('ana', ['fact', 'add', name, '--about', part, '--file', 'colour.md', '--lines', '1', ...at]);
    await must('ana', ['fact', 'still', json.slug, '--file', 'colour.md', '--lines', '3', ...at]);
    commit({ 'colour.md': '# The colour of the string\n\nThe string is blue all over.\n' });
    expect(await state(json.slug)).toBe('to check');
    await must('ben', ['fact', 'still', json.slug, '--said', 'It is red under the light.', '--where', 'our call', '--on', '2026-01-15']);
    expect(await state(json.slug)).toBe('said');
  });

  it('never fetches: a file that this clone does not hold is one that it cannot tell', async () => {
    const part = await newPart();
    const fact = (await must('ana', ['fact', 'add', unique('A fact'), '--about', part, '--file', 'src/more.go', '--lines', '1-3', ...at])).json.slug;
    // A second clone that holds the names of the files, and none of their texts.
    const half = mkdtempSync(path.join(tmpdir(), 'awork-half-'));
    const ran = path.join(half, 'fetched');
    try {
      git('config', 'uploadpack.allowFilter', 'true');
      execFileSync('git', ['clone', '-q', '--no-checkout', '--filter=blob:none', `file://${folder}`, path.join(half, 'kite')], { stdio: 'ignore' });
      const inHalf = (...args: string[]): Buffer => execFileSync('git', ['-C', path.join(half, 'kite'), ...args], { stdio: ['ignore', 'pipe', 'ignore'] });
      inHalf('remote', 'set-url', 'origin', 'ssh://github.com/example/kite');
      inHalf('config', 'core.sshCommand', `touch ${ran}; false`);
      const { json } = await must('ana', ['facts', '--part', part, '--to-check', '--clone', path.join(half, 'kite')]);
      expect([json.facts, json.not_compared]).toEqual([[], [fact]]);
      expect(await printed('ana', ['facts', '--part', part, '--to-check', '--clone', path.join(half, 'kite')])).toMatch(/Not compared \(1\):\n.*\[not compared: this clone does not hold it\]/);
      expect(await printed('ana', ['part', part, '--clone', path.join(half, 'kite')])).toContain('[not compared: this clone does not hold it]');
      expect(existsSync(ran)).toBe(false);
    } finally {
      rmSync(half, { recursive: true, force: true });
    }
  });

  it('a newer fact takes the place of the old one, which stays with its reason', async () => {
    const part = await newPart();
    const old = await newFact(part);
    const { json } = await must('cora', ['fact', 'add', unique('Newer'), '--about', part, ...proof, '--replaces', old, '--why', 'a stronger string']);
    expect((await must('ana', ['part', part])).json.facts.map((f: { slug: string }) => f.slug)).toEqual([json.slug]);
    const shown = await printed('ana', [old]);
    expect(shown).toContain('no longer holds: a stronger string');
    expect(shown).toContain(`replaced by: ${json.slug}`);
    for (const again of [['fact', 'drop', old, '--why', 'x'], ['fact', 'still', old, ...proof]]) expect((await awork('ana', again)).code).toBe(1);
  });

  it('says so when it cannot look', async () => {
    const fact = await newFact(await newPart());
    const { json } = await must('ana', ['fact', fact]);
    expect([json.state, json.compared_with]).toEqual(['unknown', null]);
    expect(await printed('ana', ['fact', fact])).toContain('Not compared with the code');
    expect((await awork('ana', ['facts', '--to-check'])).code).toBe(1);
  });
});

describe('a decision or an idea', () => {
  it('can stand on a Snap too', async () => {
    const idea = (await must('ana', ['idea', 'add', '--area', 'kite', unique('Idea'), '--where', 'a test'])).json.slug;
    const { json } = await must('ana', ['snap', 'add', '--for', idea, '--said', 'A lighter sail would fly in less wind.', '--where', 'our call', '--on', '2026-01-15']);
    expect((await must('ben', [json.snap.slug])).json.proves).toEqual([idea]);
    expect(await printed('ben', [idea])).toContain('| A lighter sail would fly in less wind.');
  });
});

it('only a repository on github.com counts, and no file whose name says that it holds secrets', async () => {
  const part = await newPart();
  git('remote', 'set-url', 'origin', 'https://git.example.com/example/kite.git');
  const other = await awork('ben', ['fact', 'add', unique('A fact'), '--about', part, ...proof]);
  git('remote', 'set-url', 'origin', 'https://github.com/example/kite.git');
  expect([other.code, other.out]).toEqual([1, expect.stringContaining('no clone of example/kite')]);
  for (const address of ['https://github.com.example.com/example/kite', 'https://example.com/github.com/example/kite', 'git@example.com:github.com/kite']) expect(repositoryOf(address)).toBeNull();
  for (const address of ['https://other.example#@github.com/example/kite', 'https://other.example?@github.com/example/kite']) expect(repositoryOf(address)).toBeNull();
  const line = 'COLOUR_OF_THE_KITE=red and nothing else\n';
  const held = ['.env', '.env.local', 'deploy/prod.env', 'keys/kite.pem', 'deploy/secrets.yaml', '.aws/credentials'];
  const open = ['.env.example', 'secrets/how-to.md', 'docs/secrets.md'];
  commit(Object.fromEntries([...held, ...open].map((file) => [file, line])));
  for (const file of open) await must('ben', ['fact', 'add', unique('A fact'), '--about', part, '--file', file, '--lines', '1', ...at]);
  for (const file of held) {
    const ran = await awork('ben', ['fact', 'add', unique('A fact'), '--about', part, '--file', file, '--lines', '1', ...at]);
    expect([ran.code, ran.out]).toEqual([1, expect.stringContaining('can hold secrets')]);
  }
});

it('a word that only begins like a Part opens as before', async () => {
  const [now, part] = [await awork('ana', ['part-of-nothing']), await newPart()];
  expect(now.out).not.toContain('no Part');
  expect(now.out).toContain((await awork('ana', ['parted-of-nothing'])).out.replace('parted-of-nothing', 'part-of-nothing'));
  expect(await printed('ana', [part])).toContain(`${part}  Part`);
});

it('a Part needs no line on what it does', async () => {
  const { json } = await must('ana', ['part', 'add', unique('Bare'), '--area', 'kite']);
  expect(await printed('ben', [json.slug])).not.toContain('does:');
});

it('the address of a remote gives owner and name', () => {
  for (const address of ['https://github.com/example/kite.git', 'git@github.com:example/kite.git', 'ssh://git@github.com/example/kite', 'https://github.com/example/kite/']) {
    expect(repositoryOf(address)).toBe('example/kite');
  }
  expect(repositoryOf('kite')).toBeNull();
});

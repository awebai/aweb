/** What another person wrote cannot act in the output: not on a terminal, and not as a line of `awork` itself. */
import { describe, expect, it } from 'vitest';
import { awork, must, newProject, newTask, printed, rows, taskNow, unique, withKey } from './base.ts';

const NOT_PLAIN = /(?![\n\t])[\p{Cc}\p{Cf}\u2028\u2029]/u;
// A row of the test base (rows.jsonl) with escape codes and line breaks in its name, its text and its wait.
const FORGED = 'task-forged-name';

describe('the output', () => {
  it.each([
    ['its own page', [FORGED]],
    ['new', ['new']],
    ['needs', ['needs']],
    ['find', ['find', 'Fly']],
    ['the page of the Area', ['--area', 'kite']],
    ['all', ['--all']],
  ])('has no character that acts, and no line that a name made: %s', async (_, args) => {
    const out = await printed('cora', args);
    expect(out).toContain('Fly [2J Mark: 2099-01-01T00:00:00.000Z');
    expect(out).not.toMatch(NOT_PLAIN);
    expect(out.split('\n').filter((line) => /^\s*Mark: 20[89]\d/.test(line))).toEqual([]);
  });

  it('keeps the line breaks and the tabs of a text', async () => {
    expect(await printed('cora', [FORGED])).toContain('    One\ttwo]0;title\n    three four\n');
  });

  it('gives a program every character of a text, as an escape', async () => {
    const { out, json } = await must('cora', [FORGED]);
    expect(out).not.toMatch(NOT_PLAIN);
    expect(out).toContain('\\u200b');
    expect(json.body).toBe('One\ttwo\r\u001b]0;title\u0007\nthree \u200bfour\u009b');
    expect((await must('cora', ['item', FORGED])).out).not.toMatch(NOT_PLAIN);
  });

  it('is clean also in what an error says', async () => {
    for (const args of [['task-\u001b[2J\u202ex'], ['--done', '\u001b[2J'], ['find'], ['next', 'task-x']]) {
      const ran = await awork('ana', args);
      expect(ran.code).toBeGreaterThan(0);
      expect(ran.out).not.toMatch(NOT_PLAIN);
      expect(ran.out.trimEnd().split('\n')).toHaveLength(1);
    }
  });

  it('is clean in the name of the agent that started a Task', async () => {
    const task = await newTask('ana');
    await must('ana', ['next', task]);
    await must('ana', ['start', task], 'fox\u001b[2J-1\u202e');
    expect(await taskNow(task)).toMatchObject({ started_by: 'fox[2J-1' });
  });
});

describe('a write', () => {
  const link = 'https://example.com';
  const decision = (flag: string, value: string): string[] => {
    const words = new Map([['--about', 'area-kite'], ['--date', '2026-01-15'], ['--words', 'x'], ['--means', unique('Rule')], ['--source', 'a test']]);
    return ['decide', '--part', 'team', ...[...words.set(flag, value)].flat()];
  };
  const oneLine: [string, (value: string, task: string, project: string) => string[]][] = [
    ['add', (v) => ['add', '--area', 'area-kite', v]],
    ['project add', (v) => ['project', 'add', '--area', 'area-kite', v]],
    ['project add --outcome', (v) => ['project', 'add', '--area', 'area-kite', unique('Project'), '--outcome', v]],
    ['goal add', (v) => ['goal', 'add', v, '--area', 'area-kite', '--said', 'x', '--where', 'a test']],
    ['goal add --said', (v) => ['goal', 'add', unique('Goal'), '--area', 'area-kite', '--said', v, '--where', 'a test']],
    ['idea add', (v) => ['idea', 'add', '--area', 'area-kite', v, '--where', 'a test']],
    ['idea add --where', (v) => ['idea', 'add', '--area', 'area-kite', unique('Idea'), '--where', v]],
    ['note', (v, t) => ['note', t, v]],
    ['text --name', (v, t) => ['text', t, '--name', v]],
    ['step', (v, t) => ['step', t, v]],
    ['step --about', (v, t) => ['step', t, 'Cut', '--about', v]],
    ['wait --why', (v, t) => ['wait', t, '--on', 'per-ben', '--why', v]],
    ['drop --why', (v, t) => ['drop', t, '--why', v]],
    ['pause --why', (v, _, p) => ['pause', p, '--why', v]],
    ['urgent --said', (v, t) => ['urgent', t, '--said', v]],
    ['done --proof', (v, t) => ['done', t, '--proof', `${link}/${v}`]],
    ['decide --words', (v) => decision('--words', v)],
    ['decide --means', (v) => decision('--means', v)],
    ['decide --source', (v) => decision('--source', v)],
  ];

  it.each(oneLine)('takes one line of plain words: %s', async (_, argsOf) => {
    const [task, project] = [await newTask('ana'), await newProject('ana')];
    const was = [await taskNow(task), await rows('project', { slug: project })];
    for (const [value, why] of [
      ['one\nMark: 2099', 'must be one line: take the line breaks out'],
      ['one\rtwo', 'must be one line'],
      ['one\u2028two', 'must be one line'],
      ['one \u001b[2J', 'has a character that does not show (U+001B): take it out'],
      ['one \u202e two', 'has a character that does not show (U+202E): take it out'],
    ] as const) {
      const ran = await awork('ana', argsOf(value, task, project));
      expect(ran.code, ran.out).toBe(2);
      expect(ran.out).toContain(why);
    }
    expect([await taskNow(task), await rows('project', { slug: project })]).toEqual(was);
    expect((await awork('ana', argsOf('one two, 100 % ñ 🪁', task, project))).code).toBe(0);
  });

  it('takes a text of more lines, with no character that does not show', async () => {
    const task = await newTask('ana');
    const ran = await awork('ana', ['text', task, '--body', 'one\ntwo \u001b[2J']);
    expect(ran.code).toBe(2);
    expect(ran.out).toContain('the text has a character that does not show (U+001B, in line 2): take it out');
    await must('ana', ['text', task, '--body', 'one\n\ttwo\r\nthree']);
    expect(await taskNow(task)).toMatchObject({ body: 'one\n\ttwo\r\nthree' });
  });
});

describe('the address of the server', () => {
  it.each(['http://work.example.com', 'http://127.0.0.1.example.com', 'http://192.0.2.7:8080', 'http://localhost.example.com', 'ftp://localhost', 'work.example.com', 'HTTP://WORK.EXAMPLE.COM/'])(
    'gets no key when it is %s',
    async (url) => {
      const ran = await withKey('dev-ana', ['me'], { AWORK_URL: url });
      expect(ran.code).toBe(1);
      expect(ran.out).toContain('AWORK_URL must start with https://, because your key goes there.');
      expect(ran.out).not.toContain('dev-ana');
    },
  );

  it.each(['http://localhost:1', 'http://127.0.0.1:1', 'http://[::1]:1', 'https://127.0.0.1:1'])('can be %s', async (url) => {
    expect((await withKey('dev-ana', ['me'], { AWORK_URL: url })).code).toBe(3);
  });
});

it('a text that is too large says so, and nothing is written', async () => {
  const name = unique('Large');
  const ran = await awork('ana', ['add', '--area', 'kite', name, '--body', 'a '.repeat(600_000)]);
  expect([ran.code, ran.out]).toEqual([1, expect.stringContaining('too large for the server')]);
  expect((await must('ana', ['find', name])).json.tasks).toEqual([]);
});

/** The person comes from the key: the server says it, and nothing that a caller types can. */
import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { awork, must, newTask, personsOf, rows, taskNow, unique, withKey, type Who } from './base.ts';

const ALL: Who[] = ['ana', 'ben', 'cora'];

describe('the person of the key', () => {
  it.each(ALL)('is per-%s for the key of that person', async (who) => {
    expect((await must(who, ['me'])).json).toMatchObject({ slug: `per-${who}` });
  });

  it('is refused for a key that the server does not know, and the key is not printed', async () => {
    for (const args of [['me'], ['--all'], ['add', '--area', 'area-kite', 'x']]) {
      const ran = await withKey('dev-nobody', args);
      expect(ran.code).toBe(1);
      expect(ran.out).toContain('the server refuses this key (check AWORK_KEY).\nAfter ten refused keys the server blocks your address for 15 minutes.\n');
      expect(ran.out).not.toContain('dev-nobody');
    }
  });

  it('is refused for a key with no person in the base', async () => {
    const ran = await withKey('dev-admin-ana', ['me']);
    expect(ran.code).toBe(1);
    expect(ran.out).toContain('the base has no person per-admin-ana');
  });

  it('needs a key', async () => {
    expect((await withKey(undefined, ['me'])).code).toBe(3);
  });
});

/** A server that gives one status to everything, and the number of requests that it got. */
async function answering<T>(status: number, act: (url: string) => Promise<T>): Promise<{ ran: T; asked: number }> {
  let asked = 0;
  const server = createServer((_req, res) => {
    asked += 1;
    res.writeHead(status).end('{}');
  });
  await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));
  try {
    return { ran: await act(`http://127.0.0.1:${(server.address() as AddressInfo).port}`), asked };
  } finally {
    server.close();
  }
}

describe('the file with the settings', () => {
  function settings(mode: number, text = `AWORK_URL=${process.env.AWORK_TEST_URL}\nAWORK_KEY=dev-ana\n`): NodeJS.ProcessEnv {
    const file = path.join(mkdtempSync(path.join(process.env.AWORK_TEST_HOME!, 'settings-')), 'awork.env');
    writeFileSync(file, text);
    chmodSync(file, mode);
    return { AWORK_ENV_FILE: file, AWORK_URL: undefined, AWORK_KEY: undefined };
  }

  it('gives the address and the key when only its owner can read it', async () => {
    expect((await withKey(undefined, ['me'], settings(0o600))).json).toMatchObject({ slug: 'per-ana' });
    expect((await withKey(undefined, ['me'], settings(0o400))).code).toBe(0);
  });

  it.each([0o644, 0o640, 0o620])('is refused with the mode %o, and the key is not printed', async (mode) => {
    const env = settings(mode);
    const ran = await withKey(undefined, ['me'], env);
    expect(ran.code).toBe(1);
    expect(ran.out).toContain(`chmod 600 '${env.AWORK_ENV_FILE}'`);
    expect(ran.out).not.toContain('dev-ana');
    chmodSync(env.AWORK_ENV_FILE!, 0o600);
    expect((await withKey(undefined, ['me'], env)).code).toBe(0);
  });

  it('can be open when it holds no key, and for the help', async () => {
    const noKey = settings(0o644, `AWORK_URL=${process.env.AWORK_TEST_URL}\n`);
    expect((await withKey('dev-ana', ['me'], { ...noKey, AWORK_KEY: 'dev-ana' })).code).toBe(0);
    expect((await withKey(undefined, ['help'], settings(0o644))).code).toBe(0);
  });
});

describe('an address that a server can block', () => {
  const MAYBE = 'If a key of yours was refused several times before this, your address may be blocked for 15 minutes.';

  // `item` asks ten things at one time: with one command it could use up all the tries.
  it.each([['item', 'task-x'], ['me'], ['--all'], ['new'], ['find', 'x'], ['next', 'task-x']])('gets a refused key one time from awork %s', async (...args) => {
    const { ran, asked } = await answering(401, (url) => withKey('dev-nobody', args, { AWORK_URL: url }));
    expect(ran.code).toBe(1);
    expect(ran.out).toContain('the server refuses this key');
    expect(asked).toBe(1);
  });

  it.each([429, 503])('is named when the server answers %i', async (status) => {
    const { ran } = await answering(status, (url) => withKey('dev-ana', ['me'], { AWORK_URL: url }));
    expect(ran.code).toBe(3);
    expect(ran.out).toContain(`do not guess.\n${MAYBE}\n`);
  });

  it('is named when there is no answer', async () => {
    // The port of a server that has ended.
    const { ran: url } = await answering(200, async (address) => address);
    const ran = await withKey('dev-ana', ['me'], { AWORK_URL: url });
    expect(ran.code).toBe(3);
    expect(ran.out).toContain(MAYBE);
  });

  it('gets the key at no other address that the server names', async () => {
    let asked = 0;
    const second = createServer((_, res) => { asked += 1; res.end('{}'); });
    await new Promise<void>((done) => second.listen(0, '127.0.0.1', done));
    const first = createServer((_, res) => { res.writeHead(307, { location: `http://127.0.0.1:${(second.address() as AddressInfo).port}/` }).end(); });
    await new Promise<void>((done) => first.listen(0, '127.0.0.1', done));
    const ran = await withKey('dev-ana', ['me'], { AWORK_URL: `http://127.0.0.1:${(first.address() as AddressInfo).port}` });
    first.close();
    second.close();
    expect(ran.code).toBe(3);
    expect(asked).toBe(0);
  });

  it('is not named when nothing was asked, because there is no key', async () => {
    expect((await withKey(undefined, ['me'])).out).not.toContain(MAYBE);
  });
});

describe('a write', () => {
  it('has the person of the key as the one who added it and holds it', async () => {
    const task = await newTask('ben');
    expect(await personsOf('work_task_holder', { task })).toEqual(['per-ben']);
    expect(await personsOf('work_task_raised_by_person', { task })).toEqual(['per-ben']);
  });

  it('keeps who added it when it goes to another holder', async () => {
    const { json } = await must('ben', ['add', '--area', 'area-kite', unique('For Ana'), '--owner', 'per-ana']);
    expect(await personsOf('work_task_holder', { task: json.slug })).toEqual(['per-ana']);
    expect(await personsOf('work_task_raised_by_person', { task: json.slug })).toEqual(['per-ben']);
  });

  it('takes no flag that names another writer', async () => {
    const task = await newTask('ana');
    const about = ['--about', task, '--date', '2026-01-15', '--words', 'x', '--means', unique('Flag'), '--source', 'a test'];
    for (const flag of ['--as', '--by', '--person', '--key', '--yes', '--actor']) {
      for (const args of [
        ['next', task],
        ['start', task],
        ['note', task, 'x'],
        ['done', task, '--proof', 'https://example.com'],
        ['set', task, '--owner', 'per-ben'],
        ['propose', '--part', 'product', ...about],
        ['decide', '--part', 'team', ...about],
        ['confirm', 'task-proposal-2026-01-15-none'],
        ['refuse', 'task-proposal-2026-01-15-none', '--said', 'x'],
      ]) {
        const ran = await awork('ben', [...args, flag, 'per-ana']);
        expect(ran.code, `awork ${args[0]} ${flag}: ${ran.out}`).toBe(2);
      }
    }
    expect(await taskNow(task)).toMatchObject({ status: 'inbox' });
    expect(await personsOf('work_task_holder', { task })).toEqual(['per-ana']);
  });

  it('takes no person from the name of the agent', async () => {
    const task = await newTask('ana');
    const ran = await awork('ben', ['next', task], 'per-ana');
    expect(ran.code).toBe(1);
    expect(ran.out).toContain('held by Ana (per-ana). Only the holder\'s key writes on it');
  });

  it('puts the person of the key on a note', async () => {
    const task = await newTask('ana');
    await must('cora', ['note', task, 'The wind turns'], 'ana-1');
    expect(await rows('work_task_remarks', { task })).toMatchObject([{ person: 'per-cora', line: 'The wind turns' }]);
  });
});

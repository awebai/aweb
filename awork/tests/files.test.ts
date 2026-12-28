/**
 * Which files `--body-file` takes: several persons read what an agent writes, so a file comes only
 * from the temporary folder or from the agent's own folder, and a private key from nowhere.
 */
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { newTask, taskNow, unique, withKey, type Ran } from './base.ts';

// Not in the temporary folder: there, every file that is not hidden is allowed.
const root = mkdtempSync(path.join(import.meta.dirname, '..', 'node_modules', '.files-test-'));
const temporary = mkdtempSync('/var/tmp/awork-files-');
afterAll(() => [root, temporary].forEach((folder) => rmSync(folder, { recursive: true, force: true })));

const at = (...names: string[]): string => path.join(root, ...names);
/** A person's home with an agent's folder in it, whose `work` is a link to a tree elsewhere. */
beforeAll(() => {
  for (const folder of ['home/.ssh', 'home/agents/fox/.keys', 'home/agents/fox/notes', 'home/tree/.git', 'home/agents/fox2', 'home/work', 'home/agents/owl']) mkdirSync(at(folder), { recursive: true });
  for (const file of ['home/.ssh/id', 'home/plain.md', 'home/agents/fox/.keys/key', 'home/agents/fox/notes/a.md', 'home/tree/b.md', 'home/tree/.git/config', 'home/agents/fox2/c.md', 'home/work/e.md', 'home/agents/owl/f.md']) writeFileSync(at(file), 'some words\n');
  symlinkSync(at('home/tree'), at('home/agents/fox/work'));
  symlinkSync(at('home'), at('home/agents/owl/work'));
  symlinkSync(at('home/.ssh/id'), at('home/agents/fox/notes/link.md'));
  symlinkSync(at('home/.ssh/id'), path.join(temporary, 'link.md'));
  writeFileSync(path.join(temporary, 'd.md'), 'some words\n');
});

const fox = (): NodeJS.ProcessEnv => ({ HOME: at('home'), OATS_INSTANCE_HOME: at('home/agents/fox') });
async function text(file: string, env: NodeJS.ProcessEnv = fox()): Promise<Ran> {
  return withKey('dev-ana', ['add', '--area', 'area-kite', unique('Task'), '--body-file', file], env);
}

describe('--body-file', () => {
  it.each([
    ["the agent's own folder", () => at('home/agents/fox/notes/a.md')],
    ['its work, which is a link', () => at('home/agents/fox/work/b.md')],
    ['the temporary folder', () => path.join(temporary, 'd.md')],
  ])('takes a file from %s', async (_, file) => {
    const ran = await text(file());
    expect(ran.out).not.toContain('refused');
    expect((await taskNow(ran.json.slug)).body).toContain('some words');
  });

  it.each([
    ["a key in the person's home", () => at('home/.ssh/id')],
    ["any other file of the person's home", () => at('home/plain.md')],
    ['the folder of another agent, whose name starts the same', () => at('home/agents/fox2/c.md')],
    ["the agent's own hidden folder", () => at('home/agents/fox/.keys/key')],
    ['a hidden folder of its work', () => at('home/agents/fox/work/.git/config')],
    ["a link in the agent's folder to a key", () => at('home/agents/fox/notes/link.md')],
    ['a link in the temporary folder to a key', () => path.join(temporary, 'link.md')],
    ['a way up out of the folder', () => `${at('home/agents/fox')}/../../.ssh/id`],
  ])('refuses %s', async (_, file) => {
    const ran = await text(file());
    expect([ran.code, ran.out]).toEqual([1, expect.stringContaining('standard input: --body-file -')]);
  });

  it('refuses the file of the settings, also in a folder that is allowed', async () => {
    const file = path.join(temporary, 'settings.env');
    writeFileSync(file, 'AWORK_KEY=another-key\n', { mode: 0o600 });
    expect((await text(file)).code).toBe(0);
    symlinkSync(file, path.join(temporary, 'settings-link'));
    for (const name of ['settings.env', 'settings-link']) {
      const ran = await text(path.join(temporary, name), { ...fox(), AWORK_ENV_FILE: file });
      expect([ran.code, ran.out]).toEqual([1, expect.stringContaining('no settings')]);
    }
  });

  it("opens nothing more when the agent's work is a link to the person's home", async () => {
    const env = { HOME: at('home'), OATS_INSTANCE_HOME: at('home/agents/owl') };
    expect((await text(at('home/agents/owl/f.md'), env)).code).toBe(0);
    for (const file of ['home/plain.md', 'home/agents/owl/work/plain.md']) expect((await text(at(file), env)).code).toBe(1);
  });

  it("opens nothing more when a setting names the person's home, or all of the disk", async () => {
    for (const folder of [at('home'), root, '/']) {
      for (const name of ['OATS_INSTANCE_HOME', 'TMPDIR']) {
        for (const file of ['home/plain.md', 'home/work/e.md']) expect((await text(at(file), { HOME: at('home'), [name]: folder })).code).toBe(1);
      }
    }
  });
});

describe('a private key', () => {
  // Put together here, so that no file of the repository looks like a key.
  const forms = [['-----BEGIN ', 'PRIVATE KEY-----'], ['-----BEGIN OPENSSH ', 'PRIVATE KEY-----'], ['-----BEGIN PGP ', 'PRIVATE KEY BLOCK-----'], ['---- BEGIN SSH2 ENCRYPTED ', 'PRIVATE KEY ----'], ['AGE-SECRET', '-KEY-1QQQ']].map((parts) => parts.join(''));
  it.each(forms)('is refused from a file that is allowed, and in the words of a command', async (form) => {
    const file = path.join(temporary, 'e.md');
    writeFileSync(file, `Look:\n${form}\nabc\n`);
    const task = await newTask('ana');
    for (const ran of [await text(file), await withKey('dev-ana', ['note', task, form]), await withKey('dev-ana', ['add', '--area', 'kite', 'x', '--body', form])]) {
      expect([ran.code, ran.out]).toEqual([1, expect.stringContaining('looks like a private key')]);
      expect(ran.out).not.toContain(form);
    }
  });

  it('is not what a text about keys is', async () => {
    const file = path.join(temporary, 'f.md');
    writeFileSync(file, 'The private key stays with the agent. -----BEGIN PUBLIC KEY-----\n');
    expect((await text(file)).code).toBe(0);
  });
});

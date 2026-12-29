/** What belongs to the hosted service: its holder alone hands it over, and no decision moves it. */
import { describe, expect, it } from 'vitest';
import { awork, aworkWith, decisionOfTwo, must, newProject, newTask, personsOf, printed, rows, taskNow, unique, type Ran, type Who } from './base.ts';

// In the test base, Cora holds the hosted service.
const NEVER = (slug: string) => `refused: ${slug} belongs to the hosted service: only Cora (per-cora) hands it over.`;
const area = ['--area', 'area-kite'];
const words = (about: string) => ['--about', about, '--date', '2026-01-15', '--words', 'x', '--means', unique('Ben takes it'), '--source', 'a test'];

const mark = (who: Who, slug: string, value = 'yes') => awork(who, ['set', slug, '--hosted', value]);
const propose = (about: string) => awork('ana', ['propose', '--part', 'product', '--move-to', 'per-ben', ...words(about)]);
const moveArgs = (slug: string, decision: string) => ['set', slug, '--owner', 'per-ben', '--by-decision', decision];

const hostedTask = async (): Promise<string> => (await must('cora', ['add', ...area, unique('Server'), '--hosted'])).json.slug;
const hostedProject = async (): Promise<string> => (await must('cora', ['project', 'add', ...area, unique('Servers'), '--hosted'])).json.slug;
const inProject = async (project: string): Promise<string> => (await must('cora', ['add', '--project', project, unique('Disk')])).json.slug;

function expectRefused(ran: Ran, ...texts: string[]): void {
  expect(ran.code, ran.out).toBe(1);
  for (const text of texts) expect(ran.out).toContain(text);
}

const kinds = [
  ['Task', () => newTask('cora'), hostedTask, 'work_task_holder', 'task'],
  ['Project', () => newProject('cora'), hostedProject, 'work_project_holder', 'project'],
] as const;

describe.each(kinds)('a %s of the hosted service', (_, make, makeHosted, holders, kind) => {
  const holderOf = (slug: string) => personsOf(holders, { [kind]: slug });
  const isMarked = async (slug: string) => (await rows<{ hosted?: boolean }>(kind, { slug }))[0]!.hosted === true;

  it('moves by no decision: it cannot be proposed', async () => {
    const slug = await makeHosted();
    expectRefused(await propose(slug), `awork propose: --move-to: ${NEVER(slug)}`);
    // A decision about it that moves nothing is as before.
    await decisionOfTwo(slug);
  });

  it.each(['ana', 'ben', 'cora'] as const)('moves by no decision that is older than its mark, with the key of %s', async (who) => {
    const slug = await make();
    const decision = await decisionOfTwo(slug, '--move-to', 'per-ben');
    expect((await mark('cora', slug)).code).toBe(0);
    expectRefused(await awork(who, moveArgs(slug, decision)), `awork set --by-decision: ${NEVER(slug)}`);
    expect(await holderOf(slug)).toEqual(['per-cora']);
  });

  it('does not move when the mark comes just before the write', async () => {
    const slug = await make();
    const decision = await decisionOfTwo(slug, '--move-to', 'per-ben');
    const ran = await aworkWith(() => must('cora', ['set', slug, '--hosted', 'yes']), 'ben', moveArgs(slug, decision));
    expect(ran.acted).toBe(true);
    expectRefused(ran, NEVER(slug));
    expect(await holderOf(slug)).toEqual(['per-cora']);
  });

  it('is not proposed when the mark comes just before the write', async () => {
    const slug = await make();
    const ran = await aworkWith(() => must('cora', ['set', slug, '--hosted', 'yes']), 'ana', ['propose', '--part', 'product', '--move-to', 'per-ben', ...words(slug)]);
    expect(ran.acted).toBe(true);
    expectRefused(ran, NEVER(slug));
  });

  it('has its mark from the person who holds it and the hosted service, and from no other', async () => {
    const slug = await make();
    expectRefused(await mark('ana', slug), 'held by Cora (per-cora)');
    expect(await isMarked(slug)).toBe(false);
    expect((await mark('cora', slug)).json).toMatchObject({ slug, hosted: true, changed: true });
    expect((await mark('cora', slug)).json).toMatchObject({ hosted: true, changed: false });
    expectRefused(await mark('ben', slug, 'no'), 'held by Cora (per-cora)');
    expect(await isMarked(slug)).toBe(true);
    expect((await mark('cora', slug, 'no')).json).toMatchObject({ hosted: false, changed: true });
    expect(await isMarked(slug)).toBe(false);
  });

  it('gets no mark from a holder who does not hold the hosted service', async () => {
    const slug = kind === 'task' ? await newTask('ana') : await newProject('ana');
    expectRefused(await mark('ana', slug), 'only Cora (per-cora), who holds the hosted service, sets this mark');
    expect(await isMarked(slug)).toBe(false);
  });

  it('is handed over by its holder when the mark is off', async () => {
    const slug = await makeHosted();
    expectRefused(await awork('cora', ['set', slug, '--owner', 'per-ben']), `${slug} belongs to the hosted service`, `awork set ${slug} --hosted no`);
    expect(await holderOf(slug)).toEqual(['per-cora']);
    await must('cora', ['set', slug, '--hosted', 'no']);
    await must('cora', ['set', slug, '--owner', 'per-ben']);
    expect(await holderOf(slug)).toEqual(['per-ben']);
  });

  it('is not handed over when the mark comes just before the write', async () => {
    const slug = await make();
    const ran = await aworkWith(() => must('cora', ['set', slug, '--hosted', 'yes']), 'cora', ['set', slug, '--owner', 'per-ben']);
    expect(ran.acted).toBe(true);
    expectRefused(ran, `${slug} belongs to the hosted service`);
    expect(await holderOf(slug)).toEqual(['per-cora']);
  });

  it('is added with its mark by any person, for the one who holds the service', async () => {
    const add = (...more: string[]) => awork('ana', [...(kind === 'task' ? ['add'] : ['project', 'add']), ...area, unique('New'), '--hosted', ...more]);
    const { json } = await add('--owner', 'per-cora');
    expect(json).toMatchObject({ hosted: true });
    expect(await isMarked(json.slug)).toBe(true);
    expect(await holderOf(json.slug)).toEqual(['per-cora']);
    for (const more of [[], ['--owner', 'per-ben']]) expectRefused(await add(...more), 'so Cora (per-cora) holds it', '--owner per-cora');
  });

  it('says so where a person reads it', async () => {
    const slug = await makeHosted();
    expect(await printed('ana', [slug])).toContain('hosted service: only its holder hands it over');
    expect((await must('ana', ['item', slug])).json).toMatchObject({ hosted: true });
    expect((await printed('ana', ['--all'])).split('\n').find((l) => l.includes(slug))).toContain('[hosted service]');
    const plain = await make();
    expect(await printed('ana', [plain])).not.toContain('hosted');
    expect((await must('ana', ['item', plain])).json).toMatchObject({ hosted: false });
  });

  it('takes yes or no, alone', async () => {
    const slug = await make();
    for (const args of [['--hosted', 'maybe'], ['--hosted', 'yes', '--owner', 'per-ben'], ['--hosted', 'yes', '--by-decision', 'nt-dec-x'], ['--hosted']]) {
      expect((await awork('cora', ['set', slug, ...args])).code).toBe(2);
    }
  });
});

describe('a Task in a Project of the hosted service, with no mark of its own', () => {
  it('belongs to it: no decision moves it', async () => {
    const project = await newProject('cora');
    const task = await inProject(project);
    const decision = await decisionOfTwo(task, '--move-to', 'per-ben');
    await must('cora', ['set', project, '--hosted', 'yes']);
    expect((await taskNow(task)).hosted).toBeUndefined();
    expectRefused(await awork('ben', moveArgs(task, decision)), `awork set --by-decision: ${NEVER(task)}`);
    expectRefused(await propose(task), `awork propose: --move-to: ${NEVER(task)}`);
    expect(await personsOf('work_task_holder', { task })).toEqual(['per-cora']);
  });

  it.each(['set --hosted', 'set --project'])('does not move when its Project makes it one just before the write: %s', async (way) => {
    const project = way === 'set --hosted' ? await newProject('cora') : await hostedProject();
    const task = way === 'set --hosted' ? await inProject(project) : await newTask('cora');
    const decision = await decisionOfTwo(task, '--move-to', 'per-ben');
    const act = way === 'set --hosted' ? ['set', project, '--hosted', 'yes'] : ['set', task, '--project', project];
    const ran = await aworkWith(() => must('cora', act), 'ben', moveArgs(task, decision));
    expect(ran.acted).toBe(true);
    expectRefused(ran, NEVER(task));
    expect(await personsOf('work_task_holder', { task })).toEqual(['per-cora']);
  });

  it('is handed over when it is out of the Project', async () => {
    const project = await hostedProject();
    const task = await inProject(project);
    expect((await must('cora', ['set', task, '--hosted', 'no'])).json).toMatchObject({ hosted: true, changed: false });
    expectRefused(await awork('cora', ['set', task, '--owner', 'per-ben']), `awork set ${task} --project none`);
    await must('cora', ['set', task, '--project', 'none']);
    await must('cora', ['set', task, '--owner', 'per-ben']);
    expect(await personsOf('work_task_holder', { task })).toEqual(['per-ben']);
  });

  it('is held by the person who holds the service: at add, and when it joins the Project', async () => {
    const project = await hostedProject();
    expectRefused(await awork('ana', ['add', '--project', project, unique('Disk')]), `${project} belongs to the hosted service`, '--owner per-cora');
    const added = await must('ana', ['add', '--project', project, unique('Disk'), '--owner', 'per-cora']);
    expect(await personsOf('work_task_holder', { task: added.json.slug })).toEqual(['per-cora']);
    const task = await newTask('ana');
    expectRefused(await awork('ana', ['set', task, '--project', project]), `${project} belongs to the hosted service`, 'does not hold that service');
    expect(await rows('work_task_projects', { task })).toEqual([]);
  });

  it.each(['add', 'set --project'])('is not joined by another holder when the mark comes just before the write: %s', async (way) => {
    const project = await newProject('cora');
    const mark = () => must('cora', ['set', project, '--hosted', 'yes']);
    const task = way === 'add' ? null : await newTask('ana');
    const ran = await aworkWith(mark, 'ana', task ? ['set', task, '--project', project] : ['add', '--project', project, unique('Disk')]);
    expect(ran.acted).toBe(true);
    expectRefused(ran, `${project} belongs to the hosted service`);
    if (!task) expect(ran.out).toMatch(/add_work_item\(task-[a-z0-9-]+\)/);
    expect(await rows('work_project_task_slugs', { project })).toEqual([]);
  });

  it('is not said to move when the mark is newer than the proposal', async () => {
    const task = await newTask('cora');
    const words = ['--about', task, '--date', '2026-01-15', '--words', 'x', '--means', unique('Rule'), '--source', 'a test', '--move-to', 'per-ben'];
    const [first, second] = [await must('ben', ['propose', '--part', 'product', ...words]), await must('ben', ['propose', '--part', 'product', ...words.with(7, unique('Rule'))])];
    expect(await printed('ana', ['confirm', first.json.slug])).toContain(`it moves ${task} to per-ben`);
    await must('cora', ['set', task, '--hosted', 'yes']);
    const says = await printed('ana', ['confirm', second.json.slug]);
    expect(says).toContain('it moves nothing now');
    expect(says).not.toContain('--by-decision');
  });

  it('says so where a person reads it', async () => {
    const project = await hostedProject();
    const task = await inProject(project);
    expect(await printed('ana', [task])).toContain('hosted service: only its holder hands it over');
    expect((await must('ana', ['item', task])).json).toMatchObject({ hosted: true });
    expect((await printed('ana', [project])).split('\n').find((l) => l.includes(task))).toContain('[hosted service]');
  });

  it('keeps a mark of its own in another Project', async () => {
    const task = await hostedTask();
    await must('cora', ['set', task, '--project', await newProject('ana')]);
    expectRefused(await propose(task), NEVER(task));
  });
});

describe('a Task that changes its Project', () => {
  it('stays in the old one when the new one does not take it', async () => {
    const [old, next] = [await newProject('ana'), await newProject('cora')];
    const task = (await must('ana', ['add', '--project', old, unique('Task')])).json.slug;
    const ran = await aworkWith(() => must('cora', ['set', next, '--hosted', 'yes']), 'ana', ['set', task, '--project', next]);
    expect([ran.acted, ran.code]).toEqual([true, 1]);
    expect((await rows<{ slug: string }>('work_task_projects', { task })).map((p) => p.slug)).toEqual([old]);
  });
});

/** One person holds a Task or a Project: only their key writes on it. When they are away: by-decision.test.ts. */
import { describe, expect, it } from 'vitest';
import { projectWrites, taskWrites } from './holder-writes.ts';
import { awork, must, newProject, newTask, personsOf, rows, startedTask, taskNow, unique, type Who } from './base.ts';

const holderOf = (task: string): Promise<string[]> => personsOf('work_task_holder', { task });

describe('next', () => {
  it('is the word of the holder; another person can only propose it', async () => {
    const task = await newTask('ana');
    const ran = await awork('ben', ['next', task]);
    expect(ran.code).toBe(1);
    expect(ran.out).toContain('held by Ana (per-ana)');
    await must('ben', ['propose-next', task]);
    expect(await taskNow(task)).toMatchObject({ status: 'inbox' });
    expect((await must('ana', ['next', task])).json).toMatchObject({ status: 'next', proposed_by: ['per-ben'] });
  });

  it('is the word of the holder also when another person added the Task', async () => {
    const { json } = await must('ben', ['add', '--area', 'area-kite', unique('For Cora'), '--owner', 'per-cora']);
    expect((await awork('ben', ['next', json.slug])).code).toBe(1);
    await must('cora', ['next', json.slug]);
  });

  it('does not take a started Task back', async () => {
    const task = await startedTask('ana', 'fox-1');
    const ran = await awork('ana', ['next', task]);
    expect(ran.code).toBe(1);
    expect(ran.out).toContain('started by the agent fox-1');
    expect(await taskNow(task)).toMatchObject({ status: 'in_progress' });
  });
});

describe('start', () => {
  it('is for the holder, after next', async () => {
    const task = await newTask('ana');
    expect((await awork('ana', ['start', task], 'fox-1')).out).toContain('move it on first');
    await must('ana', ['next', task]);
    const other = await awork('ben', ['start', task], 'owl-1');
    expect(other.code).toBe(1);
    expect(other.out).toContain('held by Ana (per-ana)');
    await must('ana', ['start', task], 'fox-1');
    expect(await taskNow(task)).toMatchObject({ status: 'in_progress', started_by: 'fox-1' });
  });

  it('gives a Task to one agent when several start it at one instant', async () => {
    const task = await newTask('ana');
    await must('ana', ['next', task]);
    const agents = ['fox-1', 'fox-2', 'fox-3', 'fox-4', 'fox-5'];
    const ran = await Promise.all(agents.map((agent) => awork('ana', ['start', task], agent)));
    const winners = agents.filter((_, i) => ran[i]!.code === 0);
    expect(winners).toHaveLength(1);
    expect(await taskNow(task)).toMatchObject({ started_by: winners[0] });
    for (const r of ran.filter((x) => x.code !== 0)) expect(r.out).toContain(`by the agent ${winners[0]}`);
  });

  it('holds the Task while it waits, and a wait that ends puts it back in progress', async () => {
    const task = await startedTask('ana', 'fox-1');
    await must('ana', ['wait', task, '--on', 'per-ben', '--why', 'Ben has the thread']);
    const again = await awork('ana', ['start', task], 'fox-2');
    expect(again.code).toBe(1);
    expect(again.out).toContain('already started (waiting) by the agent fox-1');
    await must('ana', ['free', task]);
    expect(await taskNow(task)).toMatchObject({ status: 'in_progress', started_by: 'fox-1' });
  });

  it('puts a held Task back in progress when what it waits for is done', async () => {
    const blocker = await startedTask('ben', 'owl-1');
    const task = await startedTask('ana', 'fox-1');
    await must('ana', ['wait', task, '--on', blocker, '--why', 'It needs the field']);
    expect((await must('ben', ['done', blocker, '--proof', 'https://example.com/field'])).json.freed).toEqual([task]);
    expect(await taskNow(task)).toMatchObject({ status: 'in_progress', started_by: 'fox-1' });
  });

  it.each([
    ['done', ['done', '--proof', 'https://example.com']],
    ['cancelled', ['drop', '--why', 'x']],
  ])('is refused on a Task that is %s, also as a take-over', async (status, [verb, ...more]) => {
    const task = await startedTask('ana', 'fox-1');
    await must('ana', [verb!, task, ...more]);
    for (const args of [['start', task], ['start', task, '--take-over']]) {
      const ran = await awork('ana', args, 'fox-2');
      expect(ran.code).toBe(1);
      expect(ran.out).toContain(`already ${status}`);
    }
  });
});

describe('start --take-over', () => {
  it('sets the new agent, says the old one, and changes nothing else', async () => {
    const task = await startedTask('ana', 'fox-1');
    await must('ana', ['wait', task, '--on', 'per-ben', '--why', 'Ben has the thread']);
    const { json } = await must('ana', ['start', task, '--take-over'], 'fox-2');
    expect(json).toMatchObject({ started_by: 'fox-2', taken_from: 'fox-1', status: 'waiting' });
    expect(await taskNow(task)).toMatchObject({ status: 'waiting', started_by: 'fox-2' });
  });

  it('is for the holder only, and only for a started Task', async () => {
    const task = await startedTask('ana', 'fox-1');
    expect((await awork('ben', ['start', task, '--take-over'], 'owl-1')).out).toContain('held by Ana (per-ana)');
    expect(await taskNow(task)).toMatchObject({ started_by: 'fox-1' });
    const idle = await newTask('ana');
    expect((await awork('ana', ['start', idle, '--take-over'], 'fox-2')).out).toContain('nobody started');
  });
});

describe('set --owner', () => {
  it('is for the holder, and moves next and start with it', async () => {
    const task = await newTask('ana');
    for (const who of ['ben', 'cora'] as Who[]) {
      const ran = await awork(who, ['set', task, '--owner', 'per-ben']);
      expect(ran.code).toBe(1);
      expect(ran.out).toContain('held by Ana (per-ana). Only the holder\'s key writes on it');
    }
    await must('ana', ['set', task, '--owner', 'per-ben']);
    expect(await holderOf(task)).toEqual(['per-ben']);
    expect((await awork('ana', ['next', task])).code).toBe(1);
    await must('ben', ['next', task]);
    await must('ben', ['start', task], 'owl-1');
  });

  it('can go back to a person who held the Task before', async () => {
    const task = await newTask('ana');
    await must('ana', ['set', task, '--owner', 'per-ben']);
    await must('ben', ['set', task, '--owner', 'per-ana']);
    expect(await holderOf(task)).toEqual(['per-ana']);
    expect((await awork('ben', ['set', task, '--owner', 'per-ben'])).code).toBe(1);
    await must('ana', ['next', task]);
  });

  it('leaves one holder when it goes to two persons at one instant', async () => {
    const task = await newTask('ana');
    const to = ['per-ben', 'per-cora'];
    const ran = await Promise.all(to.map((person) => awork('ana', ['set', task, '--owner', person])));
    expect(ran.map((r) => r.code).sort()).toEqual([0, 1]);
    expect(await holderOf(task)).toEqual(to.filter((_, i) => ran[i]!.code === 0));
  });

  it('is refused on a held Task, also for its holder', async () => {
    const task = await startedTask('ana', 'fox-1');
    const ran = await awork('ana', ['set', task, '--owner', 'per-ben']);
    expect(ran.code).toBe(1);
    expect(ran.out).toContain('started by the agent fox-1');
    expect(await holderOf(task)).toEqual(['per-ana']);
  });

  it('leaves one holder when it runs at the same instant as a start', async () => {
    const task = await newTask('ana');
    await must('ana', ['next', task]);
    const [handed, started] = await Promise.all([awork('ana', ['set', task, '--owner', 'per-ben']), awork('ana', ['start', task], 'fox-1')]);
    expect([handed.code, started.code].sort()).toEqual([0, 1]);
    expect(await holderOf(task)).toEqual([handed.code === 0 ? 'per-ben' : 'per-ana']);
  });

  it('knows its persons, and changes nothing the second time', async () => {
    const task = await newTask('ana');
    expect((await awork('ana', ['set', task, '--owner', 'per-nobody'])).code).toBe(1);
    await must('ana', ['set', task, '--owner', 'per-cora']);
    expect((await must('ana', ['set', task, '--owner', 'per-cora'])).json).toMatchObject({ changed: false });
    expect(await holderOf(task)).toEqual(['per-cora']);
  });

  it('moves a Project by the same rule', async () => {
    const { json } = await must('ana', ['project', 'add', '--area', 'area-kite', unique('Project')]);
    expect((await awork('ben', ['set', json.slug, '--owner', 'per-ben'])).code).toBe(1);
    await must('ana', ['set', json.slug, '--owner', 'per-ben']);
    expect(await personsOf('work_project_holder', { project: json.slug })).toEqual(['per-ben']);
  });
});

// ── Every other write ───────────────────────────────────────────────────────

const projectNow = async (slug: string): Promise<Record<string, unknown>> => (await rows('project', { slug }))[0]!;
const today = '2026-01-15';

describe('a write on a Task', () => {
  const link = 'https://example.com';

  it.each(taskWrites)('%s: is refused with the key of another person, and passes with the holder\'s', async (_, argsOf, before) => {
    const task = await newTask('ana');
    await before?.(task);
    const args = await argsOf(task);
    const was = await taskNow(task);
    const waits = await personsOf('work_task_waiting_persons', { task });
    const ran = await awork('ben', args);
    expect(ran.code).toBe(1);
    expect(ran.out).toContain(`${task} is held by Ana (per-ana). Only the holder's key writes on it.`);
    expect(await taskNow(task)).toEqual(was);
    expect(await personsOf('work_task_waiting_persons', { task })).toEqual(waits);
    expect(await holderOf(task)).toEqual(['per-ana']);
    await must('ana', args);
  });

  it('names everything that the other person can do', async () => {
    const task = await newTask('ana');
    expect((await awork('ben', ['drop', task, '--why', 'x'])).out.trimEnd()).toBe(
      [
        `${task} is held by Ana (per-ana). Only the holder's key writes on it. What you can do:`,
        `  awork note ${task} "<one line>"          add a line for the holder`,
        `  awork propose-next ${task}               propose that it is next`,
        `  the holder hands it over:               awork set ${task} --owner <person>`,
        '  the holder is away: a decision of two moves it:',
        `    awork propose --part product --about ${task} --move-to <person> ...   then a second person's   awork confirm <proposal>`,
        `    awork set ${task} --owner <person> --by-decision <decision>`,
      ].join('\n'),
    );
  });

  it('is for the holder of now, not for the one before', async () => {
    const task = await newTask('ana');
    await must('ana', ['set', task, '--owner', 'per-ben']);
    expect((await awork('ana', ['text', task, '--body', 'x'])).out).toContain('held by Ben (per-ben)');
    await must('ben', ['text', task, '--body', 'x']);
  });

  it('is not needed to set a Task free: what it waits for is done by its own holder', async () => {
    const [task, blocker] = [await newTask('ana'), await newTask('ben')];
    await must('ana', ['next', task]);
    await must('ana', ['wait', task, '--on', blocker, '--why', 'x']);
    expect((await must('ben', ['done', blocker, '--proof', link])).json.freed).toEqual([task]);
  });
});

describe('a write on a Project', () => {

  it.each(projectWrites)('%s: is refused with the key of another person, and passes with the holder\'s', async (_, argsOf, before) => {
    const project = await newProject('ana');
    await before?.(project);
    const args = await argsOf(project);
    const was = await projectNow(project);
    const ran = await awork('ben', args);
    expect(ran.code).toBe(1);
    expect(ran.out).toContain(`${project} is held by Ana (per-ana). Only the holder's key writes on it.`);
    expect(ran.out).toContain(`awork add --project ${project} "<what>" --owner per-ana`);
    expect(await projectNow(project)).toEqual(was);
    expect(await personsOf('work_project_holder', { project })).toEqual(['per-ana']);
    await must('ana', args);
  });

  it('closes it one time, and a dropped one stays dropped', async () => {
    const [done, dropped] = [await newProject('ana'), await newProject('ana')];
    await must('ana', ['done', done]);
    await must('ana', ['drop', dropped, '--why', 'x']);
    for (const [project, why] of [[done, 'is already completed'], [dropped, 'was dropped; add a new Project']] as const) {
      const was = await projectNow(project);
      const ran = await awork('ana', ['done', project]);
      expect(ran.code).toBe(1);
      expect(ran.out).toContain(`${project} ${why}`);
      expect(await projectNow(project)).toEqual(was);
    }
  });

  it('is not a Task of another person in it', async () => {
    const project = await newProject('ana');
    const { json } = await must('ben', ['add', '--project', project, unique('Task')]);
    expect(await holderOf(json.slug)).toEqual(['per-ben']);
  });
});

describe('what everybody may do', () => {
  it('is to add, to note, to propose, to say yes or no, and to link a goal', async () => {
    const task = await newTask('ana');
    const project = await newProject('ana');
    const goal = (await must('ana', ['goal', 'add', unique('Goal'), '--area', 'area-kite', '--said', 'x', '--where', 'a test'])).json.slug;
    const about = (means: string) => ['--about', task, '--date', today, '--words', 'x', '--means', unique(means), '--source', 'a test'];
    await must('ben', ['add', '--project', project, unique('Task'), '--owner', 'per-ana']);
    await must('ben', ['note', task, 'A line']);
    await must('ben', ['propose-next', task]);
    await must('ben', ['idea', 'add', '--project', project, unique('Idea'), '--where', 'a test']);
    await must('ben', ['goal', 'link', goal, '--task', task, '--project', project]);
    const [yes, no] = [await must('ben', ['propose', '--part', 'product', ...about('Yes')]), await must('ben', ['propose', '--part', 'product', ...about('No')])];
    await must('cora', ['confirm', yes.json.slug]);
    await must('cora', ['refuse', no.json.slug, '--said', 'x']);
    for (const read of [[task], [project], ['item', task], ['find', 'Task'], ['needs', 'per-ana']]) await must('ben', read);
  });
});

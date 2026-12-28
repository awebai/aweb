/** The holder is away: a decision of two persons about a Task or a Project moves it to another holder. */
import { describe, expect, it } from 'vitest';
import { awork, aworkWith, decisionOfTwo as decided, must, newProject, newTask, personsOf, printed, rows, startedTask, taskNow, unique, type Who } from './base.ts';

const today = '2026-01-15';
const holderOf = (task: string): Promise<string[]> => personsOf('work_task_holder', { task });

describe('set --owner --by-decision', () => {
  const words = (about: string): string[] => ['--about', about, '--date', today, '--words', 'x', '--means', unique('Ben takes it'), '--source', 'a test'];

  /** A decision of two persons that gives `about` to `to`. */
  const decisionOfTwo = (about: string, to: string | null = 'per-ben'): Promise<string> => decided(about, ...(to ? ['--move-to', to] : []));
  const move = (who: Who, slug: string, decision: string, to = 'per-ben') => awork(who, ['set', slug, '--owner', to, '--by-decision', decision]);

  it.each(['ana', 'ben', 'cora'] as const)('moves a Task with the key of %s', async (who) => {
    const task = await newTask('ana');
    const decision = await decisionOfTwo(task);
    const ran = await move(who, task, decision);
    expect(ran.json).toMatchObject({ holder: 'per-ben', from: 'per-ana', by_decision: decision, changed: true });
    expect(await holderOf(task)).toEqual(['per-ben']);
    expect(await taskNow(task)).toMatchObject({ status: 'inbox' });
    expect(await rows('work_task_remarks', { task })).toMatchObject([
      { person: `per-${who}`, line: `Moved from Ana (per-ana) to Ben (per-ben) by the decision ${decision}` },
    ]);
    expect((await awork('ana', ['next', task])).out).toContain('held by Ben (per-ben)');
    await must('ben', ['next', task]);
  });

  it('takes a started Task from the agent that has it: it is next, and its new holder can start it', async () => {
    const task = await startedTask('ana', 'fox-1');
    const { json, code } = await move('cora', task, await decisionOfTwo(task));
    expect(code).toBe(0);
    expect(json).toMatchObject({ was_started_by: 'fox-1', status: 'next' });
    const now = await taskNow(task);
    expect(now).toMatchObject({ status: 'next' });
    expect(now.started_by ?? null).toBeNull();
    expect((await awork('ana', ['text', task, '--body', 'x'], 'fox-1')).out).toContain('held by Ben (per-ben)');
    await must('ben', ['start', task], 'owl-1');
    expect(await taskNow(task)).toMatchObject({ status: 'in_progress', started_by: 'owl-1' });
  });

  it('keeps the waits of a started Task: it is next when they end', async () => {
    const task = await startedTask('ana', 'fox-1');
    await must('ana', ['wait', task, '--on', 'per-cora', '--why', 'x']);
    expect((await move('ben', task, await decisionOfTwo(task))).json).toMatchObject({ was_started_by: 'fox-1', status: 'waiting' });
    expect(await personsOf('work_task_waiting_persons', { task })).toEqual(['per-cora']);
    expect((await must('ben', ['free', task])).json).toMatchObject({ status: 'next' });
  });

  it('moves a Project', async () => {
    const project = await newProject('ana');
    expect((await move('ben', project, await decisionOfTwo(project))).code).toBe(0);
    expect(await personsOf('work_project_holder', { project })).toEqual(['per-ben']);
    await must('ben', ['pause', project, '--why', 'x']);
  });

  it('moves it one time for each decision, and a second run changes nothing', async () => {
    const task = await newTask('ana');
    const decision = await decisionOfTwo(task);
    expect((await move('ben', task, decision)).code).toBe(0);
    expect((await move('ben', task, decision)).json).toMatchObject({ changed: false });
    await must('ben', ['set', task, '--owner', 'per-ana']);
    const again = await move('ben', task, decision);
    expect(again.code).toBe(1);
    expect(again.out).toContain(`moved the holder of ${task} already`);
    expect(await holderOf(task)).toEqual(['per-ana']);
    expect((await move('ben', task, await decisionOfTwo(task))).code).toBe(0);
  });

  it('is one move when two persons do it at one instant', async () => {
    const task = await newTask('ana');
    const decision = await decisionOfTwo(task);
    const ran = await Promise.all([move('ben', task, decision), move('cora', task, decision)]);
    expect(ran.map((r) => r.code)).toEqual([0, 0]);
    expect(ran.map((r) => r.json.changed).sort()).toEqual([false, true]);
    expect(await holderOf(task)).toEqual(['per-ben']);
    expect(await rows('work_task_remarks', { task })).toHaveLength(1);
  });

  // Each needs a Task and a decision of its own, so all of them in one test come near its limit.
  it.each([
    ['1 to 6', 1, 6],
    ['7 to 12', 7, 12],
    ['13 and after', 13, Infinity],
  ])('is one move also when the other person does it just before any request of the first: %s', async (_, first, last) => {
    let acted = true;
    for (let nth = first; acted && nth <= last; nth += 1) {
      const task = await newTask('ana');
      const args = ['set', task, '--owner', 'per-ben', '--by-decision', await decisionOfTwo(task)];
      const ran = await aworkWith(() => must('cora', args), 'ben', args, nth, 'requests');
      acted = ran.acted;
      expect(ran.code, `before request ${nth}: ${ran.out}`).toBe(0);
      expect(ran.json.changed).toBe(!acted);
      expect(await holderOf(task)).toEqual(['per-ben']);
      expect(await rows('work_task_remarks', { task })).toHaveLength(1);
    }
    // Only the last of these comes to the end: past the write, which is the last request.
    expect(acted).toBe(last !== Infinity);
  }, 120_000);

  const refusals: [string, (task: string) => Promise<string>, string][] = [
    ['that a second person did not confirm yet', async (task) => (await must('ben', ['propose', '--part', 'product', ...words(task)])).json.slug, 'is a proposal'],
    ['about another Task', async () => decisionOfTwo(await newTask('ana')), ', not about '],
    ['about the Area', async () => decisionOfTwo('area-kite', null), 'is about area-kite, not about '],
    ['that gives it to another person', async (task) => decisionOfTwo(task, 'per-cora'), 'to per-cora, not to per-ben'],
    ['that names no new holder', async (task) => decisionOfTwo(task, null), 'does not name a new holder, so it moves nothing'],
    ['of the part hosted', async (task) => (await must('cora', ['decide', '--part', 'hosted', ...words(task)])).json.note, 'is of the part hosted'],
    ['of the part team', async (task) => (await must('ana', ['decide', '--part', 'team', ...words(task)])).json.note, 'is of the part team'],
    ['that a newer one replaced', async (task) => {
      const old = await decisionOfTwo(task);
      await decided(task, '--replaces', old);
      return old;
    }, 'a newer decision replaced it'],
    ['that is not there', async () => 'nt-dec-nothing', 'no decision nt-dec-nothing'],
    ['that is only an idea', async () => (await must('ben', ['idea', 'add', '--area', 'area-kite', unique('Idea'), '--where', 'a test'])).json.slug, 'no decision nt-'],
  ];

  it.each(refusals)('is refused by a decision %s', async (_, make, why) => {
    const task = await newTask('ana');
    const decision = await make(task);
    for (const who of ['ana', 'ben'] as const) {
      const ran = await move(who, task, decision);
      expect(ran.code).toBe(1);
      expect(ran.out).toContain('awork set --by-decision: refused: ');
      expect(ran.out).toContain(why);
    }
    expect(await holderOf(task)).toEqual(['per-ana']);
  });

  it('is refused by a decision with one yes', async () => {
    // Rows of the test base (rows.jsonl): `awork` makes no such decision.
    const ran = await move('ben', 'task-lone-knot', 'nt-dec-lone-knot');
    expect(ran.code).toBe(1);
    expect(ran.out).toContain('has the yes of per-ben only. It needs the yes of two persons.');
    expect(await holderOf('task-lone-knot')).toEqual(['per-ana']);
  });

  it.each([
    ['Task', newTask, 'work_task_holder', 'task'],
    ['Project', newProject, 'work_project_holder', 'project'],
  ] as const)('is refused by a decision that is older than the present holder: a %s', async (_, make, holders, param) => {
    const slug = await make('ana');
    const older = await decisionOfTwo(slug);
    await must('ana', ['set', slug, '--owner', 'per-cora']);
    const ran = await move('ben', slug, older);
    expect(ran.code).toBe(1);
    expect(ran.out).toContain(`${older} is older than the present holder: propose a new one.`);
    expect(await personsOf(holders, { [param]: slug })).toEqual(['per-cora']);
    expect((await move('ben', slug, await decisionOfTwo(slug))).json).toMatchObject({ holder: 'per-ben', from: 'per-cora' });
  });

  it('needs the person, and no other field with it', async () => {
    const task = await newTask('ana');
    for (const more of [[], ['--owner', 'per-ben', '--due', today], ['--due', today]]) {
      expect((await awork('ben', ['set', task, '--by-decision', 'nt-dec-x', ...more])).code).toBe(2);
    }
  });
});

describe('propose --move-to', () => {
  const words = (about: string): string[] => ['--about', about, '--date', today, '--words', 'x', '--means', unique('Cora takes it'), '--source', 'a test'];

  it.each([
    ['Task', newTask],
    ['Project', newProject],
  ] as const)('says what the yes moves, to the person who gives it: a %s', async (_, make) => {
    const slug = await make('ana');
    const line = `moves ${slug} to per-cora`;
    const made = await must('ana', ['propose', '--part', 'product', '--move-to', 'cora', ...words(slug)]);
    const proposal: string = made.json.slug;
    expect(made.json).toMatchObject({ move_to: 'per-cora' });
    expect((await must('ben', [proposal])).json).toMatchObject({ about: slug, move_to: 'per-cora' });
    const ask = (await must('ben', ['new'])).json.waits_for.find((a: { slug: string }) => a.slug === proposal);
    expect(ask).toMatchObject({ moves: { slug, to: 'per-cora' } });
    for (const args of [[proposal], ['new'], ['needs']]) expect(await printed('ben', args)).toContain(line);
    const said = await printed('ben', ['confirm', proposal]);
    const decision = proposal.replace('task-proposal-', 'nt-dec-');
    expect(said).toContain(`it ${line}, with any person's key: awork set ${slug} --owner per-cora --by-decision ${decision}`);
    expect(await printed('ben', [decision])).toContain(line);
    expect((await must('ana', ['set', slug, '--owner', 'per-cora', '--by-decision', decision])).json).toMatchObject({ holder: 'per-cora' });
  });

  it('is for the part product, about a Task or a Project, and a person of the base', async () => {
    const task = await newTask('ana');
    for (const [part, about] of [['hosted', task], ['product', 'area-kite']] as const) {
      const ran = await awork('ana', ['propose', '--part', part, '--move-to', 'per-ben', ...words(about)]);
      expect(ran.code).toBe(2);
      expect(ran.out).toContain('--move-to is only for --part product, about a Task or a Project');
    }
    expect((await awork('ana', ['decide', '--part', 'team', '--move-to', 'per-ben', ...words(task)])).code).toBe(2);
    expect((await awork('ana', ['propose', '--part', 'product', '--move-to', 'per-nobody', ...words(task)])).out).toContain('no person "per-nobody"');
  });
});

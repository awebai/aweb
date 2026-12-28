/** A hand-over in the instant before a write: the old holder's write does not land. */
import { describe, expect, it } from 'vitest';
import { projectWrites, taskWrites } from './holder-writes.ts';
import { awork, aworkWith, decisionOfTwo, must, newProject, newTask, personsOf, rows, taskNow, unique } from './base.ts';

const toBen = (slug: string) => () => must('ana', ['set', slug, '--owner', 'per-ben']);

describe('a Task that goes to another holder just before the write', () => {
  // A done Task stays with its holder.
  it.each(taskWrites.filter(([name]) => name !== 'done, one more proof'))('%s: is refused, and changes nothing', async (_, argsOf, before) => {
    const task = await newTask('ana');
    await before?.(task);
    const args = await argsOf(task);
    const was = await taskNow(task);
    const waits = await personsOf('work_task_waiting_persons', { task });
    const ran = await aworkWith(toBen(task), 'ana', args);
    expect(ran.acted).toBe(true);
    expect(ran.code).toBe(1);
    expect(ran.out).toContain(`${task} is held by Ben (per-ben). Only the holder's key writes on it.`);
    expect(await taskNow(task)).toEqual(was);
    expect(await personsOf('work_task_waiting_persons', { task })).toEqual(waits);
    expect(await personsOf('work_task_holder', { task })).toEqual(['per-ben']);
  });

  it('stops a verb with more than one write where it is', async () => {
    const [task, blocker] = [await newTask('ana'), await newTask('cora')];
    const ran = await aworkWith(toBen(task), 'ana', ['wait', task, '--on', 'per-cora', '--on', blocker, '--why', 'x'], 2);
    expect(ran.acted).toBe(true);
    expect(ran.out).toContain('held by Ben (per-ben)');
    expect(await personsOf('work_task_waiting_persons', { task })).toEqual(['per-cora']);
    expect(await rows('task_dependencies', { slug: task })).toEqual([]);
    await must('ben', ['free', task]);
  });

  it('stops a start before it ends the waits', async () => {
    const task = await newTask('ana');
    await must('ana', ['next', task]);
    await must('ana', ['wait', task, '--on', 'per-cora', '--why', 'x']);
    const decision = await decisionOfTwo(task, '--move-to', 'per-ben');
    const move = () => must('cora', ['set', task, '--owner', 'per-ben', '--by-decision', decision]);
    const ran = await aworkWith(move, 'ana', ['start', task], 2);
    expect(ran.acted).toBe(true);
    expect(ran.code).toBe(1);
    expect(ran.out).toContain('held by Ben (per-ben)');
    expect(await personsOf('work_task_waiting_persons', { task })).toEqual(['per-cora']);
    expect(await taskNow(task)).toMatchObject({ status: 'next', waiting_on: 'x' });
  });
});

describe('a Project that goes to another holder just before the write', () => {
  it.each(projectWrites)('%s: is refused, and changes nothing', async (_, argsOf, before) => {
    const project = await newProject('ana');
    await before?.(project);
    const args = await argsOf(project);
    const was = await rows('project', { slug: project });
    const ran = await aworkWith(toBen(project), 'ana', args);
    expect(ran.acted).toBe(true);
    expect(ran.code).toBe(1);
    expect(ran.out).toContain(`${project} is held by Ben (per-ben). Only the holder's key writes on it.`);
    expect(await rows('project', { slug: project })).toEqual(was);
    expect(await personsOf('work_project_holder', { project })).toEqual(['per-ben']);
  });

  it('is not closed over a Task that another person adds in that instant', async () => {
    const project = await newProject('ana');
    const ran = await aworkWith(() => awork('ben', ['add', '--project', project, unique('Task')]), 'ana', ['done', project]);
    expect(ran.acted).toBe(true);
    expect(ran.out).toContain('while tasks are open');
    expect(await rows('project', { slug: project })).toMatchObject([{ status: 'active' }]);
  });
});

describe('set', () => {
  it('keeps what another agent of the holder sets just before its write', async () => {
    const task = await newTask('ana');
    await must('ana', ['set', task, '--due', '2026-02-01']);
    const other = () => must('ana', ['set', task, '--due', '2026-02-10', '--for', 'per-cora', '--remind-at', '2026-02-09T09:00:00Z']);
    const ran = await aworkWith(other, 'ana', ['set', task, '--kind', 'errand']);
    expect(ran.acted).toBe(true);
    expect(ran.json).toMatchObject({ due: '2026-02-10', original_due: '2026-02-01', task_kind: 'errand', doer: 'person' });
    expect(await taskNow(task)).toMatchObject({ due: '2026-02-10', original_due: '2026-02-01', kind: 'errand', doer: 'person' });
    expect(String((await taskNow(task)).remind_at)).toContain('2026-02-09T09:00:00');
  });

  it('is refused when the Task is done just before its write', async () => {
    const task = await newTask('ana');
    const ran = await aworkWith(() => must('ana', ['done', task, '--proof', 'https://example.com']), 'ana', ['set', task, '--due', '2026-02-01']);
    expect(ran.code).toBe(1);
    expect(ran.out).toContain('is already done');
    expect((await taskNow(task)).due).toBeUndefined();
  });
});

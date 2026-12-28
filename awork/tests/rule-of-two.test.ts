/**
 * The rule of two: a decision on the product has the yes of two persons, one on the hosted service
 * the yes of the person who holds it (per-cora here), and a choice inside one team's work one yes.
 */
import { describe, expect, it } from 'vitest';
import { awork, aworkWith, decisionOfTwo, must, newProject, newTask, personsOf, printed, rows, startedTask, taskNow, unique, type Ran, type Who } from './base.ts';

const DATE = '2026-01-15';

function words(means: string, about = 'area-kite'): string[] {
  return ['--about', about, '--date', DATE, '--words', 'as we said', '--means', means, '--source', 'a test'];
}

const decide = (who: Who, part: string, means = unique('Rule')): Promise<Ran> => awork(who, ['decide', '--part', part, ...words(means)]);

async function propose(who: Who, part: string, ...more: string[]): Promise<string> {
  const { json } = await must(who, ['propose', '--part', part, ...words(unique('Rule')), ...more]);
  expect(json.slug).toMatch(/^task-proposal-/);
  return json.slug;
}

const noteOf = (proposal: string): string => proposal.replace(/^task-proposal-/, 'nt-dec-');
const isDecided = async (proposal: string): Promise<boolean> => (await rows('note', { slug: noteOf(proposal) })).length > 0;
const yesesOf = (proposal: string): Promise<string[]> => personsOf('work_note_yeses', { note: noteOf(proposal) });

describe('the part product', () => {
  it.each(['ana', 'ben', 'cora'] as const)('cannot be decided by %s alone', async (who) => {
    const ran = await decide(who, 'product');
    expect(ran.code).toBe(1);
    expect(ran.out).toContain('needs the yes of two persons');
  });

  it('is no decision with one yes, and the same person cannot give the second', async () => {
    const proposal = await propose('ana', 'product');
    const again = await awork('ana', ['confirm', proposal]);
    expect(again.code).toBe(1);
    expect(again.out).toContain('per-ana already said yes');
    expect(await isDecided(proposal)).toBe(false);
    expect(await personsOf('work_task_yeses', { task: proposal })).toEqual(['per-ana']);
  });

  it('is a decision with the yes of a second person, and carries both', async () => {
    const proposal = await propose('ana', 'product');
    expect((await must('ben', ['confirm', proposal])).json).toMatchObject({ decided: true, note: noteOf(proposal) });
    expect(await yesesOf(proposal)).toEqual(['per-ana', 'per-ben']);
    expect(await taskNow(proposal)).toMatchObject({ status: 'done' });
  });

  it('is one decision with two yeses when two persons confirm at one instant', async () => {
    const proposal = await propose('ana', 'product');
    const ran = await Promise.all([awork('ben', ['confirm', proposal]), awork('cora', ['confirm', proposal])]);
    expect(ran.map((r) => r.code).sort()).toEqual([0, 1]);
    const first = ran[0].code === 0 ? 'per-ben' : 'per-cora';
    expect(await yesesOf(proposal)).toEqual(['per-ana', first]);
  });

  it('stays closed after a no, for every person', async () => {
    const proposal = await propose('ana', 'product');
    await must('cora', ['refuse', proposal, '--said', 'not now']);
    for (const who of ['ana', 'ben', 'cora'] as const) {
      const ran = await awork(who, ['confirm', proposal]);
      expect(ran.code).toBe(1);
      expect(ran.out).toContain('already cancelled');
    }
    expect(await isDecided(proposal)).toBe(false);
  });

  it('carries its text, "standing" and what it is about into the decision', async () => {
    const task = await newTask('ana');
    const { json } = await must('ana', ['propose', '--part', 'product', '--standing', ...words(unique('Rule'), task), '--body', 'Why: a\nPlan: b\nWith a no: c']);
    await must('ben', ['confirm', json.slug]);
    const [note] = await rows<{ body: string; standing: boolean; part: string }>('note', { slug: noteOf(json.slug) });
    expect(note).toMatchObject({ standing: true, part: 'product' });
    expect(note!.body).toContain('Why: a\nPlan: b\nWith a no: c');
    expect(await rows('work_note_about_task', { note: noteOf(json.slug) })).toMatchObject([{ slug: task }]);
  });
});

describe('the part hosted', () => {
  it('is decided by the person who holds it, alone', async () => {
    const { json } = await must('cora', ['decide', '--part', 'hosted', ...words(unique('Rule'))]);
    expect(await personsOf('work_note_yeses', { note: json.note })).toEqual(['per-cora']);
  });

  it.each(['ana', 'ben'] as const)('is not decided by %s', async (who) => {
    const ran = await decide(who, 'hosted');
    expect(ran.code).toBe(1);
    expect(ran.out).toContain('Cora (per-cora) holds the hosted service');
  });

  it('is no decision with the yes of all the others, and is one with the holder\'s', async () => {
    const proposal = await propose('ana', 'hosted');
    expect((await must('ben', ['confirm', proposal])).json).toMatchObject({ decided: false, needs: 'per-cora' });
    expect(await isDecided(proposal)).toBe(false);
    expect((await must('cora', ['confirm', proposal])).json).toMatchObject({ decided: true });
    expect(await yesesOf(proposal)).toEqual(['per-ana', 'per-ben', 'per-cora']);
  });

  it('is decided at once when its holder proposes it', async () => {
    const { json } = await must('cora', ['propose', '--part', 'hosted', ...words(unique('Rule'))]);
    expect(json).toMatchObject({ part: 'hosted', yes: ['per-cora'] });
    expect(json.note).toMatch(/^nt-dec-/);
  });
});

describe('the part team', () => {
  it.each(['ana', 'ben', 'cora'] as const)('is decided by %s with one yes', async (who) => {
    const { json } = await must(who, ['decide', '--part', 'team', ...words(unique('Rule'))]);
    expect(await personsOf('work_note_yeses', { note: json.note })).toEqual([`per-${who}`]);
    expect((await rows('note', { slug: json.note }))[0]).toMatchObject({ part: 'team' });
  });

  it('is never a proposal, and no other part has its rule', async () => {
    expect((await awork('ana', ['propose', '--part', 'team', ...words(unique('Rule'))])).out).toContain('awork decide --part team');
    expect((await decide('ana', 'other')).code).toBe(2);
  });
});

describe('the part team, about work that another person holds', () => {
  const choose = (who: Who, about: string) => awork(who, ['decide', '--part', 'team', ...words(unique('Choice'), about)]);

  it('is not decided by a person who neither holds the Task nor asked for it', async () => {
    const task = (await must('ben', ['add', '--area', 'area-kite', unique('For Ana'), '--owner', 'per-ana'])).json.slug;
    const ran = await choose('cora', task);
    expect(ran.code).toBe(1);
    expect(ran.out).toContain(`Ana (per-ana) holds ${task}, so it is not a choice of your team alone.`);
    expect(ran.out).toContain('awork propose --part product');
    expect(ran.out).toContain(`awork note ${task}`);
    expect(await rows('work_task_decisions', { task })).toEqual([]);
    for (const who of ['ana', 'ben'] as const) expect((await choose(who, task)).code).toBe(0);
  });

  it('is not decided about a Project of another person', async () => {
    const project = await newProject('ana');
    expect((await choose('ben', project)).out).toContain(`Ana (per-ana) holds ${project}`);
    expect((await choose('ana', project)).code).toBe(0);
  });
});

describe('a decision that replaces another one', () => {
  const note = async (slug: string) => (await rows<{ archived?: boolean }>('note', { slug }))[0]!;
  const of = async (who: Who, part: 'hosted' | 'team', ...more: string[]) => awork(who, ['decide', '--part', part, ...words(unique('Rule')), ...more]);

  it('is seen by the second person before their yes, and ends the old one with it', async () => {
    const old = await decisionOfTwo('area-kite');
    const { json } = await must('ana', ['propose', '--part', 'product', ...words(unique('Rule')), '--replaces', old]);
    expect(json).toMatchObject({ replaces: old });
    for (const args of [[json.slug], ['new'], ['needs']]) expect(await printed('ben', args)).toContain(`replaces ${old}`);
    expect((await must('ben', [json.slug])).json).toMatchObject({ replaces: old });
    expect((await must('ben', ['new'])).json.waits_for.find((a: { slug: string }) => a.slug === json.slug)).toMatchObject({ replaces: old });
    expect((await note(old)).archived ?? false).toBe(false);
    expect((await must('ben', ['confirm', json.slug])).json).toMatchObject({ decided: true, replaces: old });
    expect((await note(old)).archived).toBe(true);
    expect((await must('cora', [old])).json.replaced_by).toMatchObject([{ slug: noteOf(json.slug) }]);
    expect((await must('cora', [noteOf(json.slug)])).json.replaces).toMatchObject([{ slug: old }]);
  });

  it('is not the word of one person: the yes names no decision to end', async () => {
    const old = await decisionOfTwo('area-kite');
    const proposal = await propose('ana', 'product');
    expect((await awork('ben', ['confirm', proposal, '--replaces', old])).code).toBe(2);
    expect(await isDecided(proposal)).toBe(false);
    for (const [who, part] of [['cora', 'hosted'], ['ana', 'team'], ['cora', 'team']] as const) {
      const ran = await of(who, part, '--replaces', old);
      expect(ran.code).toBe(1);
      expect(ran.out).toContain(`${old} is of the part product, and this one is of the part ${part}`);
    }
    expect((await note(old)).archived ?? false).toBe(false);
  });

  it('replaces only its own part: the hosted service by its holder', async () => {
    const old = (await of('cora', 'hosted')).json.note;
    expect((await awork('ana', ['propose', '--part', 'product', ...words(unique('Rule')), '--replaces', old])).out).toContain('is of the part hosted');
    const proposal = await propose('ana', 'hosted', '--replaces', old);
    await must('ben', ['confirm', proposal]);
    expect((await note(old)).archived ?? false).toBe(false);
    await must('cora', ['confirm', proposal]);
    expect((await note(old)).archived).toBe(true);
    expect((await of('cora', 'hosted', '--replaces', noteOf(proposal))).json).toMatchObject({ replaces: noteOf(proposal) });
    expect((await note(noteOf(proposal))).archived).toBe(true);
  });

  it('replaces a choice for a team only with the key of the person who made it', async () => {
    const old = (await of('ana', 'team')).json.note;
    expect((await of('ben', 'team', '--replaces', old)).out).toContain(`${old} is the choice of per-ana, for their team`);
    expect((await note(old)).archived ?? false).toBe(false);
    expect((await of('ana', 'team', '--replaces', old)).code).toBe(0);
    expect((await note(old)).archived).toBe(true);
  });

  it('replaces no idea, no remark, and nothing that is not there', async () => {
    const task = await newTask('ana');
    const idea = (await must('ana', ['idea', 'add', '--area', 'area-kite', unique('Idea'), '--where', 'a test'])).json.slug;
    const remark = (await must('ana', ['note', task, 'A line'])).json.slug;
    for (const other of [idea, remark, 'nt-dec-nothing', task]) {
      for (const args of [['propose', '--part', 'product'], ['decide', '--part', 'team']]) {
        const ran = await awork('ana', [...args, ...words(unique('Rule')), '--replaces', other]);
        expect(ran.code).toBe(1);
        expect(ran.out).toContain(`no decision ${other} in the base`);
      }
    }
    expect((await note(idea)).archived ?? false).toBe(false);
  });

  it('is one decision when two of them would end the same one', async () => {
    const old = await decisionOfTwo('area-kite');
    const [one, two] = [await propose('ana', 'product', '--replaces', old), await propose('ana', 'product', '--replaces', old)];
    const ran = await aworkWith(() => must('cora', ['confirm', two]), 'ben', ['confirm', one]);
    expect(ran.acted).toBe(true);
    expect(ran.code).toBe(1);
    expect(ran.out).toContain(`a newer decision replaced ${old} already`);
    expect([await isDecided(one), await isDecided(two)]).toEqual([false, true]);
    await must('ben', ['refuse', one, '--said', 'x']);
  });
});

describe('an open proposal', () => {
  it('moves only by a yes or a no', async () => {
    const proposal = await propose('ana', 'product');
    const was = await taskNow(proposal);
    for (const args of [
      ['next', proposal],
      ['start', proposal],
      ['done', proposal, '--proof', 'https://example.com'],
      ['wait', proposal, '--on', 'per-ben', '--why', 'x'],
      ['free', proposal],
      ['set', proposal, '--due', '2026-02-01'],
      ['set', proposal, '--owner', 'per-ben'],
      ['text', proposal, '--name', 'Another rule'],
      ['step', proposal, 'One more'],
      ['drop', proposal, '--why', 'x'],
      ['urgent', proposal, '--said', 'now'],
      ['urgent', proposal, '--off', '--said', 'later'],
    ]) {
      const ran = await awork('ana', args);
      expect(ran.code, `awork ${args.join(' ')}: ${ran.out}`).toBe(1);
    }
    expect(await taskNow(proposal)).toEqual(was);
  });

  it.each([
    ['a yes', ['confirm']],
    ['a no', ['refuse', '--said', 'x']],
  ])('sets the Task free that waits for it, by %s', async (_, [verb, ...more]) => {
    const proposal = await propose('ana', 'product');
    const task = await startedTask('ana', 'fox-1');
    await must('ana', ['wait', task, '--on', proposal, '--why', 'It needs the answer']);
    expect(await taskNow(task)).toMatchObject({ status: 'waiting' });
    expect((await must('ben', [verb!, proposal, ...more])).json.freed).toEqual([task]);
    expect(await taskNow(task)).toMatchObject({ status: 'in_progress', started_by: 'fox-1' });
  });
});

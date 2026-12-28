/**
 * `awork new`: what waits comes from the state of the base, always whole, and each thing that
 * another person did comes one time when the caller passes its mark back.
 */
import { describe, expect, it } from 'vitest';
import { utcIso } from '../cli/src/client.ts';
import { awork, must, newTask, rows, unique, type Who } from './base.ts';

interface Answer {
  waits_for: { slug: string; name: string; why: string[]; text?: string }[];
  news: { kind: string; person: string; slug: string; name: string; task?: string }[];
  mark: string;
}

async function whatIsNew(who: Who, since?: string): Promise<Answer> {
  return (await must(who, ['new', ...(since === undefined ? [] : ['--since', since])])).json;
}

const about = (task: string, means: string): string[] => ['--about', task, '--date', '2026-01-15', '--words', 'x', '--means', means, '--source', 'a test'];

describe('what waits for a person', () => {
  it('is there at each run, with any mark, until the person did it', async () => {
    const { json } = await must('ben', ['add', '--area', 'area-kite', unique('For Ana'), '--owner', 'per-ana']);
    const waits = (a: Answer) => a.waits_for.filter((w) => w.slug === json.slug).map((w) => w.why);
    const first = await whatIsNew('ana');
    expect(waits(first)).toEqual([['added for you by per-ben, not started [inbox]']]);
    const second = await whatIsNew('ana', first.mark);
    expect(waits(second)).toEqual(waits(first));
    await must('ana', ['next', json.slug]);
    await must('ana', ['start', json.slug], 'fox-1');
    expect(waits(await whatIsNew('ana', second.mark))).toEqual([]);
  });

  it('has a proposal with its text for each person who has not answered, and for no other', async () => {
    const { json } = await must('ana', ['propose', '--part', 'product', ...about('area-kite', unique('Rule')), '--body', 'Why: a\nWith a no: b']);
    const asked = async (who: Who) => (await whatIsNew(who)).waits_for.find((w) => w.slug === json.slug);
    expect(await asked('ana')).toBeUndefined();
    for (const who of ['ben', 'cora'] as const) expect((await asked(who))?.text).toContain('Why: a\nWith a no: b');
    await must('ben', ['confirm', json.slug]);
    expect(await asked('cora')).toBeUndefined();
  });

  it('has a proposal of the part hosted only for the person who holds it', async () => {
    const { json } = await must('ana', ['propose', '--part', 'hosted', ...about('area-kite', unique('Rule'))]);
    const asked = async (who: Who) => (await whatIsNew(who)).waits_for.some((w) => w.slug === json.slug);
    expect([await asked('ana'), await asked('ben'), await asked('cora')]).toEqual([false, false, true]);
  });

  it('has a Task that waits on the person, until it is free', async () => {
    const task = await newTask('ana');
    await must('ana', ['wait', task, '--on', 'per-ben', '--why', 'Ben has the thread']);
    const asked = async () => (await whatIsNew('ben')).waits_for.find((w) => w.slug === task)?.why;
    expect(await asked()).toEqual(['waits on you (Ben has the thread)']);
    await must('ana', ['free', task]);
    expect(await asked()).toBeUndefined();
  });
});

describe('what came since the mark', () => {
  it('has each thing one time, also when it came in the last seconds before the mark', async () => {
    const task = await newTask('ana');
    const seen: string[] = [];
    let { mark } = await whatIsNew('ana');
    for (const line of ['one', 'two', 'three']) {
      await must('ben', ['note', task, line]);
      for (let again = 0; again < 2; again += 1) {
        const answer = await whatIsNew('ana', mark);
        seen.push(...answer.news.filter((n) => n.task === task).map((n) => n.name));
        mark = answer.mark;
      }
    }
    expect(seen).toEqual(['one', 'two', 'three']);
  });

  it('loses no line that is written while it reads', async () => {
    const task = await newTask('ana');
    const lines = ['a', 'b', 'c', 'd', 'e', 'f'];
    const seen: string[] = [];
    let { mark } = await whatIsNew('ana');
    const read = async () => {
      const answer = await whatIsNew('ana', mark);
      seen.push(...answer.news.filter((n) => n.task === task).map((n) => n.name));
      mark = answer.mark;
    };
    let writing = true;
    const writes = Promise.all(lines.map((line) => must('ben', ['note', task, line]))).finally(() => (writing = false));
    while (writing) await read();
    await writes;
    await read();
    expect(seen.sort()).toEqual(lines);
  });

  it('looks back 10 seconds before the mark, for a write that landed late', async () => {
    const task = await newTask('ana');
    await must('ben', ['note', task, 'late']);
    const [note] = await rows<{ at: string }>('work_task_remarks', { task });
    // A mark that knows nothing of the note, so many seconds after the note's own time.
    const markAfter = (seconds: number) => new Date(Date.parse(utcIso(note!.at)!) + seconds * 1000).toISOString();
    const has = async (mark: string) => (await whatIsNew('ana', mark)).news.some((n) => n.task === task);
    expect([await has(markAfter(9)), await has(markAfter(11))]).toEqual([true, false]);
  });

  it('leaves out what the person did, and what is about another person\'s Task', async () => {
    const [mine, other] = [await newTask('ana'), await newTask('ben')];
    const { mark } = await whatIsNew('ana');
    await must('ana', ['note', mine, 'my own line']);
    await must('cora', ['note', other, 'not for Ana']);
    const { news } = await whatIsNew('ana', mark);
    expect(news.filter((n) => n.task === mine || n.task === other)).toEqual([]);
  });

  it('says who answered a proposal, and who started and closed what a Task waits for', async () => {
    const task = await newTask('ana');
    const blocker = await newTask('ben');
    await must('ana', ['wait', task, '--on', blocker, '--why', 'x']);
    const yes = (await must('ana', ['propose', '--part', 'product', ...about(task, unique('Yes'))])).json.slug;
    const no = (await must('ana', ['propose', '--part', 'product', ...about(task, unique('No'))])).json.slug;
    const { mark } = await whatIsNew('ana');
    await must('ben', ['next', blocker]);
    await must('ben', ['start', blocker], 'owl-1');
    await must('ben', ['confirm', yes]);
    await must('cora', ['refuse', no, '--said', 'x']);
    await must('ben', ['done', blocker, '--proof', 'https://example.com']);
    const { news } = await whatIsNew('ana', mark);
    const of = (slug: string) => news.filter((n) => n.slug === slug).map((n) => `${n.person} ${n.kind}`);
    expect(of(blocker)).toEqual(['per-ben started', 'per-ben done']);
    expect(of(yes)).toEqual(['per-ben yes']);
    expect(of(no)).toEqual(['per-cora no']);
  });

  it('takes only a mark that it gave', async () => {
    for (const mark of ['yesterday', '2026-01-15', '2026-01-15T00:00:00Z_xyz', '']) {
      expect((await awork('ana', ['new', '--since', mark])).code).toBe(2);
    }
  });
});

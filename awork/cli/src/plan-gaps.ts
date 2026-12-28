/**
 * The gaps of a filed plan: what a reader of one open Task has to guess, for the last part
 * of `awork for <goal>`. Text in, gaps out: no graph here.
 *
 * It reads a Task's text line by line, without the code blocks and the done steps. A false
 * gap teaches a reader to skip the part, so the wait that is only in words is strict: it
 * would rather miss one. In one sentence, one of these:
 *   - the word, and after it the slug, at most 6 words on ("after the reader, task-x"). No
 *     other Task is named before the word (that one waits, not this Task), and no "not";
 *   - the slug, and close after it "first" or "before" ("do task-x first").
 */
import { Fences } from './plan.ts';

export interface PlanTask {
  text: string;
  doer?: string | undefined;
  /** The Task's own slug, and the Projects that it is in. */
  own: ReadonlySet<string>;
  /** Each thing that a recorded wait joins to one of `own`, in either direction. */
  joined: ReadonlySet<string>;
}

export interface PlanGaps {
  /** The text has no line that starts with `Lead:`. */
  noLead: boolean;
  /** The other gaps, one line each. */
  lines: string[];
}

/** At most so many waits, and so many dropped slugs, for one Task. */
const GAPS_LIMIT = 5;
const NO_LEAD_LIMIT = 8;
const WORDS_BETWEEN = 6;

const LEAD_LINE = /^[ \t*-]*lead:/im;
const SLUG = /(?<![\w-])(?:task|proj)-[a-z0-9]+(?:-[a-z0-9]+)*(?![\w-])/g;
const STEP = /^([ \t]*)[-*] \[([ xX~])\]/;
const SENTENCE_END = /(?<=[.!?;])[)*_"”]*\s+/;
const WAIT_WORD =
  /(?<![\w-])(?<!\b(?:not|never|longer) )(waits|wait for|after|before|needs|blocked|depends|until)(?![\w-])/gi;
const NOT = /(?<![\w-])(?:no|not|nothing)(?![\w-])/i;
/** What follows a slug: at most 3 words, then the word. Not "the first", and not "as before". */
const WAIT_AFTER_SLUG = /^[`*)\]]*(?:\s+[\w'’-]+){0,3}(?<!\b(?:the|a|its|as|not))\s+[`*]*(first|before)(?![\w-])/i;
const SAYS_DROPPED = /(?<![\w-])(?:dropped|joined|cancelled|abandoned|replaced|merged in)(?![\w-])/i;

/** The sentences of a text, without the code blocks and the done steps (their own lines under them too). */
function openSentences(text: string): string[] {
  const out: string[] = [];
  const fences = new Fences();
  let doneIndent = -1;
  for (const line of text.split(/\r\n|\r|\n/)) {
    if (fences.takes(line) || !line.trim()) continue;
    const step = STEP.exec(line);
    const indent = /^[ \t]*/.exec(line)![0].length;
    if (step) doneIndent = step[2]!.toLowerCase() === 'x' ? indent : -1;
    else if (indent <= doneIndent) doneIndent = -1;
    if (doneIndent === -1) out.push(...line.split(SENTENCE_END));
  }
  return out;
}

/** The slugs that a sentence names beside a word of waiting, each with that word. */
function waitsInWords(sentence: string, own: ReadonlySet<string>): Array<{ slug: string; word: string }> {
  const slugs = [...sentence.matchAll(SLUG)].map((m) => ({ slug: m[0], at: m.index, end: m.index + m[0].length }));
  if (slugs.length === 0) return [];
  const out: Array<{ slug: string; word: string }> = [];
  for (const m of sentence.matchAll(WAIT_WORD)) {
    const word = m[1]!.toLowerCase();
    if (slugs.some((s) => s.at < m.index && !own.has(s.slug))) continue;
    for (const s of slugs) {
      if (s.at < m.index) continue;
      const between = sentence.slice(m.index + m[0].length, s.at).replace(SLUG, '');
      const words = between.split(/\s+/).filter((w) => /\w/.test(w)).length;
      if (words <= WORDS_BETWEEN && !NOT.test(between)) out.push({ slug: s.slug, word });
    }
  }
  for (const s of slugs) {
    const m = WAIT_AFTER_SLUG.exec(sentence.slice(s.end));
    if (m) out.push({ slug: s.slug, word: m[1]!.toLowerCase() });
  }
  return out;
}

function cutList(slugs: readonly string[], limit: number): string {
  const more = slugs.length > limit ? ` and ${slugs.length - limit} more` : '';
  return `${slugs.slice(0, limit).join(', ')}${more}`;
}

/** One line for all the Tasks with no lead: a line for each would hide the other gaps. */
export function noLeadLine(slugs: readonly string[]): string {
  return `no line "Lead: <name>" in ${slugs.length} ${slugs.length === 1 ? 'Task' : 'Tasks'}: ${cutList(slugs, NO_LEAD_LIMIT)}`;
}

/**
 * The gaps of one open Task. `statusOf` gives a Task's or a Project's status;
 * `undefined` (it does not exist, or the caller may not read it) prints nothing about it.
 */
export function planGaps(task: PlanTask, statusOf: (slug: string) => string | undefined): PlanGaps {
  const lines: string[] = [];

  const waits = new Map<string, string>();
  const dropped = new Set<string>();
  const saidDropped = new Set<string>();
  for (const sentence of openSentences(task.text)) {
    for (const [slug] of sentence.matchAll(SLUG)) {
      const status = statusOf(slug);
      if (status !== 'cancelled' && status !== 'abandoned') continue;
      dropped.add(slug);
      if (SAYS_DROPPED.test(sentence)) saidDropped.add(slug);
    }
    for (const { slug, word } of waitsInWords(sentence, task.own)) {
      if (waits.has(slug) || task.own.has(slug) || task.joined.has(slug)) continue;
      const status = statusOf(slug);
      if (status === undefined || ['done', 'cancelled', 'completed', 'abandoned'].includes(status)) continue;
      waits.set(slug, word);
    }
  }
  for (const [slug, word] of [...waits].slice(0, GAPS_LIMIT)) {
    lines.push(`names ${slug} beside "${word}", and no wait is recorded`);
  }
  const old = [...dropped].filter((slug) => !saidDropped.has(slug));
  if (old.length > 0) {
    lines.push(`names ${cutList(old, GAPS_LIMIT)}, which ${old.length === 1 ? 'is' : 'are'} dropped`);
  }
  return { noLead: task.doer !== 'person' && !LEAD_LINE.test(task.text), lines };
}

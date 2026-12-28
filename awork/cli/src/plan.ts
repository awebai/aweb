/**
 * The plan inside a Task's text: a checklist that a person and an agent both read, and the one
 * change that `awork step` makes to it: one more open step, every other byte
 * as it was. Also the mark of a text, and the open steps that a new text leaves out, for
 * `awork text`. Text in, text out: no graph here.
 *
 * The plan is the first checklist at the top level (`- [ ]`, `- [~]` or `- [x]` at the start
 * of a line), outside a code block. It holds its steps, the lines under them (2 spaces or
 * more), and an empty line that has more of the same list after it. A program that draws the
 * plan can take more than this for a step: `awork done` counts every open line of the text.
 */
import { createHash } from 'node:crypto';
import { WorkError, UsageError } from './client.ts';

export const STEP_TITLE_LIMIT = 40;
export const STEP_ABOUT_SENTENCES = 2;

/** What comes after it is not the title: a time, or where the step stands. */
const STEP_INFO = ' \u2014 ';
const TOP_STEP = /^- \[([ xX~])\](?:[ \t]+(.*))?$/;
const PART = /^ {2}- \[([ xX~])\](?:[ \t]+(.*))?$/;
const UNDER_STEP = /^(?: {2}|\t)/;
const FENCE = /^[ \t]*(`{3,}|~{3,})(.*)$/;
const NOT_PLAIN_ABOUT = /^(?:- \[[ xX~]\]|`{3}|~{3})/;

export interface NewStep {
  title: string;
  /** The line under the step. */
  about?: string | undefined;
  /** The title of the step that gets this one as a part. */
  under?: string | undefined;
}

export interface PlanChange {
  body: string;
  /** False: the same open step is there already, and `body` is the text as it was. */
  added: boolean;
}

/** An open step or part of the old text that the new text does not have. */
export interface LostStep {
  title: string;
  about?: string;
  /** The step that it was a part of. */
  under?: string;
}

/** One line of the text, with the line end that it has (none on the last line). */
interface Line {
  text: string;
  end: string;
}

interface Item {
  title: string;
  /** The whole text after the box, with what follows ` — `. */
  full: string;
  /** What follows ` — `: a time, or where the step stands. */
  info: string | undefined;
  /** What is in the box: a space, `~`, `x` or `X`. */
  mark: string;
  open: boolean;
  /** The words under it, line by line. */
  about: string[];
}

export interface Step extends Item {
  parts: Item[];
  /** The last line of the step's own block: an empty line ends it. */
  last: number;
  /** The step has a code block that is not closed. The next step ends it all the same. */
  openFence: boolean;
}

interface Plan {
  steps: Step[];
  last: number;
}

function oneLine(label: string, value: string): string {
  if (/[\r\n]/.test(value)) throw new UsageError(`awork step: ${label} must be one line.`);
  return value.trim().replace(/\s+/g, ' ');
}

export function checkStepTitle(raw: string): string {
  const title = oneLine('the title', raw);
  if (!title) throw new UsageError('awork step: the title is empty.');
  const length = [...title].length;
  if (length > STEP_TITLE_LIMIT) {
    throw new UsageError(
      `awork step: the title has ${length} characters; the limit is ${STEP_TITLE_LIMIT}. Put the rest in --about.`,
    );
  }
  if (` ${title} `.includes(STEP_INFO)) {
    throw new UsageError(
      `awork step: the title has "${STEP_INFO}" in it, and what follows that is read as the step's state. A title has at most ${STEP_TITLE_LIMIT} characters and no "${STEP_INFO}". Put the rest in --about.`,
    );
  }
  return title;
}

export function checkStepAbout(raw: string): string {
  const about = oneLine('--about', raw);
  if (!about) throw new UsageError('awork step: --about is empty.');
  if (NOT_PLAIN_ABOUT.test(about)) {
    throw new UsageError('awork step: --about is plain words, not a checklist line or a code block.');
  }
  // A sentence ends before a capital letter, so "e.g. this" and "v1.2" end none.
  const sentences = about.split(/[.!?]+["')\]]*\s+(?=\p{Lu})/u).length;
  if (sentences > STEP_ABOUT_SENTENCES) {
    throw new UsageError(
      `awork step: --about has ${sentences} sentences; the limit is ${STEP_ABOUT_SENTENCES} short ones. Put the rest in the Task's text.`,
    );
  }
  return about;
}

function splitLines(body: string): Line[] {
  const lines: Line[] = [];
  for (const m of body.matchAll(/([^\r\n]*)(\r\n|\r|\n|$)/g)) {
    if (m[0] === '' && lines.length > 0 && lines[lines.length - 1]!.end === '') break;
    lines.push({ text: m[1]!, end: m[2]! });
  }
  return lines;
}

/** Follows the code fences line by line. `true`: the line is a fence, or inside one. */
export class Fences {
  private open: string | null = null;

  get inside(): boolean {
    return this.open !== null;
  }

  reset(): void {
    this.open = null;
  }

  takes(text: string): boolean {
    const m = FENCE.exec(text);
    if (this.open !== null) {
      if (m && m[1]![0] === this.open[0] && m[1]!.length >= this.open.length && !m[2]!.trim()) this.open = null;
      return true;
    }
    // A backtick after three of them on the same line is code in a sentence, not a fence.
    if (!m || (m[1]!.startsWith('`') && m[2]!.includes('`'))) return false;
    this.open = m[1]!;
    return true;
  }
}

function itemOf(match: RegExpExecArray): Item {
  const full = (match[2] ?? '').trim();
  const cut = full.lastIndexOf(STEP_INFO);
  return {
    title: cut === -1 ? full : full.slice(0, cut),
    full,
    info: cut === -1 ? undefined : full.slice(cut + STEP_INFO.length),
    mark: match[1]!,
    open: match[1] === ' ' || match[1] === '~',
    about: [],
  };
}

/** The first plan at or after line `from`, or null; `openFence` when the text ends inside a code block. */
function findPlan(lines: readonly Line[], from = 0): { plan: Plan | null; openFence: boolean } {
  const fences = new Fences();
  let first = from;
  while (first < lines.length && (fences.takes(lines[first]!.text) || !TOP_STEP.test(lines[first]!.text))) first += 1;
  if (first === lines.length) return { plan: null, openFence: fences.inside };

  const plan: Plan = { steps: [], last: first };
  let blockOpen = false;
  const endStep = (): void => {
    const step = plan.steps[plan.steps.length - 1];
    if (step && fences.inside) step.openFence = true;
    fences.reset();
  };
  for (let i = first; i < lines.length; i += 1) {
    const text = lines[i]!.text;
    if (!text.trim()) {
      if (!fences.inside) blockOpen = false;
      continue;
    }
    const top = TOP_STEP.exec(text);
    if (!top && !UNDER_STEP.test(text)) break;
    if (top) {
      endStep();
      plan.steps.push({ ...itemOf(top), parts: [], last: i, openFence: false });
      blockOpen = true;
    } else {
      const inFence = fences.takes(text);
      const step = plan.steps[plan.steps.length - 1]!;
      const part = inFence ? null : PART.exec(text);
      if (part) step.parts.push(itemOf(part));
      else if (!inFence && blockOpen) {
        const owner = text.startsWith('    ') ? (step.parts[step.parts.length - 1] ?? step) : step;
        owner.about.push(text.trim());
      }
      if (blockOpen) step.last = i;
    }
    plan.last = i;
  }
  endStep();
  return { plan, openFence: false };
}

function titleKey(title: string): string {
  return title.trim().replace(/\s+/g, ' ').toLowerCase();
}

function sameTitle(a: string, b: string): boolean {
  return titleKey(a) === titleKey(b);
}

function stepNamed(steps: readonly Step[], name: string): Step {
  const isNamed = (item: Item): boolean => sameTitle(item.title, name) || sameTitle(item.full, name);
  const named = steps.filter(isNamed);
  const open = named.filter((s) => s.open);
  if (open.length === 1) return open[0]!;
  if (open.length > 1) {
    throw new WorkError(`awork step: the plan has ${open.length} open steps "${name}"; --under needs one.`);
  }
  if (named.length > 0) {
    throw new WorkError(
      `awork step: the step "${name}" is done; a done step gets no open part. Leave --under out to add a step of its own.`,
    );
  }
  if (steps.some((s) => s.parts.some(isNamed))) {
    throw new WorkError(`awork step: "${name}" is a part, and parts are one level deep. Name its step in --under.`);
  }
  const titles = steps.filter((s) => s.open).map((s) => `"${s.title}"`);
  throw new WorkError(
    `awork step: no step "${name}" in the plan. Open steps: ${titles.length > 0 ? titles.join(', ') : 'none'}.`,
  );
}

/** Adds one open step to the plan of `body`. `title`, `about` and `under` are checked before. */
export function addPlanStep(body: string | null | undefined, step: NewStep): PlanChange {
  const text = body ?? '';
  const lines = splitLines(text);
  const eol = lines.find((l) => l.end)?.end ?? '\n';
  const { plan, openFence } = findPlan(lines);

  if (step.under !== undefined && !plan) {
    throw new WorkError('awork step: the Task has no plan yet, so there is no step for --under. Leave --under out.');
  }
  const parent = plan && step.under !== undefined ? stepNamed(plan.steps, step.under) : null;
  const siblings: readonly Item[] = parent ? parent.parts : (plan?.steps ?? []);
  if (siblings.some((s) => s.open && sameTitle(s.title, step.title))) return { body: text, added: false };

  const indent = parent ? '  ' : '';
  const added = [`${indent}- [ ] ${step.title}`];
  if (step.about !== undefined) added.push(`${indent}  ${step.about}`);

  if (parent ? parent.openFence : openFence) {
    throw new WorkError(
      `awork step: the ${parent ? `step "${parent.title}"` : "Task's text"} has a code block that is not closed, and the new line would be inside it. Close it with \`awork text\`, then run it again.`,
    );
  }
  if (!plan) {
    const section = ['## Plan', ...added].join(eol);
    if (!text.trim()) return { body: section, added: true };
    // One empty line before the section, and the end of the text as it was.
    const lastEnds = lines.length > 1 && lines[lines.length - 1]!.text === '';
    const emptyBefore = lastEnds && lines.length > 2 && !lines[lines.length - 2]!.text.trim();
    const gap = emptyBefore ? '' : lastEnds ? eol : eol + eol;
    return { body: `${text}${gap}${section}${lastEnds ? eol : ''}`, added: true };
  }

  const at = parent ? parent.last : plan.last;
  const before = lines.slice(0, at + 1).map((l) => l.text + l.end).join('');
  const after = lines.slice(at + 1).map((l) => l.text + l.end).join('');
  const block = added.join(eol);
  return {
    body: lines[at]!.end ? `${before}${block}${eol}${after}` : `${before}${eol}${block}`,
    added: true,
  };
}

/** A short mark of a Task's text. The same mark: the text did not change. */
export function textMark(body: string | null | undefined): string {
  return createHash('sha256').update(body ?? '').digest('hex').slice(0, 8);
}

/** The steps of every checklist of a text, outside its code blocks. */
export function allSteps(body: string | null | undefined): Step[] {
  const lines = splitLines(body ?? '');
  const steps: Step[] = [];
  let { plan } = findPlan(lines);
  while (plan) {
    steps.push(...plan.steps);
    plan = findPlan(lines, plan.last + 1).plan;
  }
  return steps;
}

/**
 * The open steps and parts of `before` whose title `after` does not have. A step that is
 * ticked or moved is still there; one with a new title counts as lost. Of two with one title,
 * each needs its own in `after`.
 */
export function lostOpenSteps(before: string | null | undefined, after: string | null | undefined): LostStep[] {
  const left = new Map<string, number>();
  for (const step of allSteps(after)) {
    for (const item of [step, ...step.parts]) {
      const key = titleKey(item.title);
      left.set(key, (left.get(key) ?? 0) + 1);
    }
  }
  const takeOne = (item: Item): boolean => {
    const key = titleKey(item.title);
    const count = left.get(key) ?? 0;
    if (count > 0) left.set(key, count - 1);
    return count > 0;
  };
  const old = allSteps(before).flatMap((step): Array<{ item: Item; under?: string }> => [
    { item: step },
    ...step.parts.map((part) => ({ item: part, under: step.title })),
  ]);
  for (const { item } of old) if (!item.open) takeOne(item);
  return old
    .filter(({ item }) => item.open && !takeOne(item))
    .map(({ item, under }) => ({
      title: item.title,
      ...(item.about.length > 0 ? { about: item.about.join(' ') } : {}),
      ...(under !== undefined ? { under } : {}),
    }));
}

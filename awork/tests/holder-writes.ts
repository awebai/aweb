/** Every write on a Task or a Project that only its holder's key may do: its name, its arguments, and what comes before it. */
import { must, newProject, unique } from './base.ts';

type Write = [name: string, args: (slug: string) => string[] | Promise<string[]>, before?: (slug: string) => Promise<unknown>];

const link = 'https://example.com';

export const taskWrites: Write[] = [
  ['text', (t) => ['text', t, '--body', 'Another text']],
  ['text --name', (t) => ['text', t, '--name', 'Another name']],
  ['step', (t) => ['step', t, 'Cut the cloth']],
  ['wait', (t) => ['wait', t, '--on', 'per-cora', '--why', 'x']],
  ['free', (t) => ['free', t], (t) => must('ana', ['wait', t, '--on', 'per-ben', '--why', 'x'])],
  ['done', (t) => ['done', t, '--proof', link]],
  ['done, one more proof', (t) => ['done', t, '--proof', `${link}/2`], (t) => must('ana', ['done', t, '--proof', link])],
  ['drop', (t) => ['drop', t, '--why', 'x']],
  ['urgent', (t) => ['urgent', t, '--said', 'now']],
  ['urgent, again', (t) => ['urgent', t, '--said', 'now, really'], (t) => must('ana', ['urgent', t, '--said', 'now'])],
  ['urgent --off', (t) => ['urgent', t, '--off', '--said', 'later'], (t) => must('ana', ['urgent', t, '--said', 'now'])],
  ['next', (t) => ['next', t]],
  ['start', (t) => ['start', t], (t) => must('ana', ['next', t])],
  ['set --due', (t) => ['set', t, '--due', '2026-02-01']],
  ['set --remind-at', (t) => ['set', t, '--remind-at', '2026-02-01T09:00:00Z']],
  ['set --kind', (t) => ['set', t, '--kind', 'research']],
  ['set --for', (t) => ['set', t, '--for', 'per-cora']],
  ['set --project', async (t) => ['set', t, '--project', await newProject('ben')]],
  ['set --from', async (t) => ['set', t, '--from', (await must('ben', ['idea', 'add', '--area', 'area-kite', unique('Idea'), '--where', 'a test'])).json.slug]],
  ['set --owner', (t) => ['set', t, '--owner', 'per-cora']],
];

export const projectWrites: Write[] = [
  ['text', (p) => ['text', p, '--outcome', 'It flies']],
  ['done', (p) => ['done', p]],
  ['drop', (p) => ['drop', p, '--why', 'x']],
  ['pause', (p) => ['pause', p, '--why', 'x']],
  ['resume', (p) => ['resume', p], (p) => must('ana', ['pause', p, '--why', 'x'])],
  ['urgent', (p) => ['urgent', p, '--said', 'now']],
  ['urgent --off', (p) => ['urgent', p, '--off', '--said', 'later'], (p) => must('ana', ['urgent', p, '--said', 'now'])],
  ['wait', async (p) => ['wait', p, '--on', await newProject('ben'), '--why', 'x']],
  ['free', (p) => ['free', p], async (p) => must('ana', ['wait', p, '--on', await newProject('ben'), '--why', 'x'])],
  ['set --owner', (p) => ['set', p, '--owner', 'per-cora']],
];

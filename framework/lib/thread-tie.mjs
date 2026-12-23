/** lib/thread-tie.mjs — feature thread-tie: an agent tied to the thread that it works for.
 *
<<<<<<< HEAD
 *  `oats spawn … --for-thread <conversation_id>` (which `aweb spawn` hands over) ties the new agent to a
=======
 *  `oats spawn … --for-thread <conversation_id>` ties the new agent to a
>>>>>>> origin/one-organisation
 *  thread of the person's, with exactly one of `--thread-title <title>` (the agent opens its own thread
 *  under that one) or `--doing <what it does there>` (it works for that thread and opens none), and,
 *  with `--doing` only, `--for-task <slug>` (the Task it does). The spawn records the tie in the new
 *  home's instance.json:
 *
 *    "forThread": {"conversationId": "<uuid>", "opensThread": true | false, "title": <text> | null,
 *                  "doing": <text> | null, "task": <slug> | null}
 *
 *  `opensThread` true with a title (and no doing, no task); false with a doing (and no title). A home
 *  spawned without `--for-thread` has no key. Only the spawn writes it, and it is kept for the agent's
<<<<<<< HEAD
 *  whole life: a stop, a start and `oats instance upgrade` carry the record as it is. An `oats status
 *  --json` instance row says it as `forThread`, read and checked here: a record that is not of this shape
 *  reads null, as does a home with none (lib/instance-listing.mjs). The text of status does not show it.
 *  The mail lines that go with a tie (`starting:`, `agent:`) are the aweb client's, never the kernel's.
=======
 *  whole life: a stop and a start carry the record as it is. An `oats status
 *  --json` instance row says it as `forThread`, read and checked here: a record that is not of this shape
 *  reads null, as does a home with none (lib/instance-listing.mjs). The text of status does not show it.
 *  Any mail line that goes with a tie is the aweb client's, never the kernel's.
>>>>>>> origin/one-organisation
 *  Dependency-free: status loads it. */
export const THREAD_TIE_FEATURE = "thread-tie";

/** A conversation id: a lowercase UUID, as aweb prints it. */
export const CONVERSATION_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** A Task's slug, as a thread's `task:` line names it; never the word `none`. */
export const TASK_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
/** A title or a doing: at most this many Unicode code points. */
export const THREAD_TEXT_MAX = 60;
/** The spawn flags of the tie, as `oats spawn` takes them (lib/command-flags.mjs). */
export const THREAD_TIE_FLAGS = Object.freeze(["--for-thread", "--thread-title", "--doing", "--for-task"]);

/** A title or a doing as the record holds it: trimmed, each run of white space one space, cut at
 *  THREAD_TEXT_MAX code points and trimmed again. "" when nothing is left. */
export function threadText(value) {
  const one = String(value).trim().replace(/\s+/g, " ");
  return [...one].slice(0, THREAD_TEXT_MAX).join("").trim();
}

const isTaskSlug = (v) => typeof v === "string" && TASK_SLUG_RE.test(v) && v !== "none";

/** The record the spawn flags give: `flags` holds each of `forThread`, `threadTitle`, `doing` and
 *  `forTask` as the CLI read it (undefined when not given, true when given with no value, else the
 *  text). → `{ record }` (null without `--for-thread`) or `{ problem }`: the refusal's message, which
 *  the spawn answers E_BAD_ARGS before anything is read or written. */
export function forThreadOfFlags({ forThread, threadTitle, doing, forTask } = {}) {
  const given = (v) => v !== undefined;
  if (!given(forThread)) {
    const stray = [["--thread-title", threadTitle], ["--doing", doing], ["--for-task", forTask]].find(([, v]) => given(v));
    return stray ? { problem: `${stray[0]} goes with --for-thread <conversation_id>` } : { record: null };
  }
  if (forThread === true || !String(forThread).trim()) return { problem: "--for-thread needs a conversation id (a lowercase UUID)" };
  if (!CONVERSATION_ID_RE.test(String(forThread))) return { problem: `--for-thread ${JSON.stringify(String(forThread))} is not a conversation id: a lowercase UUID, 8-4-4-4-12 hexadecimal digits` };
  if (given(threadTitle) && given(doing)) return { problem: "--thread-title and --doing exclude each other: --thread-title when the agent opens its own thread under the thread, --doing when it works for the thread and opens none" };
  if (!given(threadTitle) && !given(doing)) return { problem: "--for-thread needs --thread-title <title> (the agent opens its own thread under it) or --doing <what it does there> (it opens none)" };
  if (given(forTask) && !given(doing)) return { problem: "--for-task goes only with --doing: an agent that opens its own thread names its Task there" };
  const conversationId = String(forThread);
  if (given(threadTitle)) {
    const title = threadTitle === true ? "" : threadText(threadTitle);
    if (!title) return { problem: "--thread-title needs a title" };
    return { record: { conversationId, opensThread: true, title, doing: null, task: null } };
  }
  const what = doing === true ? "" : threadText(doing);
  if (!what) return { problem: "--doing needs what the agent does there" };
  if (given(forTask) && !isTaskSlug(forTask)) return { problem: `--for-task ${forTask === true ? "needs a Task's slug" : `${JSON.stringify(String(forTask))} is not a Task's slug`}: lowercase letters, digits and dashes, at most 64, not starting with a dash, and never "none"` };
  return { record: { conversationId, opensThread: false, title: null, doing: what, task: given(forTask) ? forTask : null } };
}

const isText = (v) => typeof v === "string" && v.length > 0 && v === threadText(v);

/** The record's tie (instance.json `forThread`), checked: the record when it is of the shape above,
 *  else null (a home with none, or one whose record is not that). */
export function readForThread(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const keys = Object.keys(value).sort().join(",");
  if (keys !== "conversationId,doing,opensThread,task,title") return null;
  const { conversationId, opensThread, title, doing, task } = value;
  if (typeof conversationId !== "string" || !CONVERSATION_ID_RE.test(conversationId)) return null;
  if (opensThread === true) return isText(title) && doing === null && task === null ? { conversationId, opensThread, title, doing, task } : null;
  if (opensThread === false) return title === null && isText(doing) && (task === null || isTaskSlug(task)) ? { conversationId, opensThread, title, doing, task } : null;
  return null;
}

/** A status row's field for the record `meta`: always `{ forThread }`, the checked tie or null. */
export const forThreadRow = (meta) => ({ forThread: readForThread(meta?.forThread) });

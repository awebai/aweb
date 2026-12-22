/** What the kernel reads on the screen of opencode's terminal interface (harness `opencode`,
 *  opencode 2; rows as captured from 2.6.7, test/helpers/opencode-screens/).
 *
 *  opencode draws its input box as rows that begin with `┃`, closed by an edge row (`╹▀▀▀…`). The
 *  box's last row names the agent, then the model and the provider a submitted message goes to:
 *  `┃  Build · claude-haiku-4-5 anthropic`. A launch gives the model and its provider their ids as
 *  display names (core.mjs opencodeProviderConfig), so the row of a launched agent reads
 *  `<model id> <provider id>` and nothing else does.
 *
 *  Why it is read: opencode starts on a default model of its own and applies the configured one a
 *  moment later, and its interface lets a person choose another at any time. A message typed while
 *  the row names another model goes to that model. So the kernel types only while the row names
 *  the agent's own. */
const ROW = /^\s*┃\s+\S.*? · (\S.*?)\s*$/;
const EDGE = /^\s*╹▀+\s*$/;
const BOX = /^\s*┃(.*)$/;
/** The words opencode shows, in an empty input box, before a session's first message. */
const PLACEHOLDER = /^Ask anything…/;

/** The input box at the bottom of the screen: `{ shown, rows }`, the model and provider its last
 *  row names and the text of its rows above that one; or null when the screen has no such box. */
function inputBox(text) {
  const lines = String(text ?? "").split("\n");
  for (let edge = lines.length - 1; edge > 0; edge--) {
    if (!EDGE.test(lines[edge])) continue;
    const shown = ROW.exec(lines[edge - 1])?.[1];
    if (shown === undefined) return null;
    const rows = [];
    for (let i = edge - 2; i >= 0 && BOX.test(lines[i]); i--) rows.unshift(BOX.exec(lines[i])[1].trim());
    return { shown, rows: rows.filter(Boolean) };
  }
  return null;
}
/** What the row under opencode's input box names (`claude-haiku-4-5 anthropic`), or null. */
export const opencodeModelRow = (text) => inputBox(text)?.shown ?? null;
/** What that row reads for a launched agent on `model` (`<provider>/<model id>`). */
export function opencodeShown(model) {
  const at = String(model).indexOf("/");
  return `${model.slice(at + 1)} ${model.slice(0, at)}`;
}
/** Whether the box holds nothing a person or a paste put there: no text, or opencode's placeholder. */
const empty = (box) => box.rows.length === 0 || (box.rows.length === 1 && PLACEHOLDER.test(box.rows[0]));
/** Whether opencode's input box holds text (a person's draft, or a paste not yet sent). */
export function opencodeDraft(text) {
  const box = inputBox(text);
  return box !== null && !empty(box);
}
/** Whether a message typed now goes to `model`, alone: the row names it and the box is empty.
 *  Text already in the box would be joined to the input and submitted with it. */
export function opencodeTakesInput(text, model) {
  const box = inputBox(text);
  return box !== null && box.shown === opencodeShown(model) && empty(box);
}
/** Whether opencode has started and waits for its first message on `model`: the row names it, and
 *  the box above it shows opencode's placeholder. */
export function opencodeReady(text, model) {
  const box = inputBox(text);
  return box?.shown === opencodeShown(model) && box.rows.length === 1 && PLACEHOLDER.test(box.rows[0]);
}
/** Whether the box shows `pasted`, and nothing else, on `model`: what must be seen before the Enter
 *  that sends it. opencode shows a short paste as its words (wrapped to the box) and a longer one
 *  as its count of lines, `[Pasted ~5 lines]`. */
export function opencodeShowsPaste(text, model, pasted) {
  const box = inputBox(text);
  if (box === null || box.shown !== opencodeShown(model) || empty(box)) return false;
  const squeeze = (s) => s.replace(/\s+/g, "");
  if (squeeze(box.rows.join("")) === squeeze(pasted)) return true;
  return box.rows.length === 1 && box.rows[0] === `[Pasted ~${pasted.split("\n").length} lines]`;
}
/** `oats session inspect`'s `state` for an opencode home, from its screen: `blocked` while an
 *  input would be refused for what a person can see and change there (the row names another model,
 *  or the box holds text); otherwise null, and the state stays what it was. */
export function opencodeInspectState(text, model) {
  const box = inputBox(text);
  return box !== null && (box.shown !== opencodeShown(model) || !empty(box)) ? "blocked" : null;
}

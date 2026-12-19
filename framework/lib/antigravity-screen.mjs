import { readFileSync } from "node:fs";
import { devChannelDifference, normalizeScreen } from "./launch-prompt-fixtures.mjs";

/** What the kernel reads on the screen of agy, the Antigravity CLI (harness `antigravity`). agy has
 *  no hook for its dialogs, so its screen is the only evidence of what it shows. The workspace-trust
 *  question is matched exactly against recorded entries (lib/launch-prompt-fixtures/antigravity-trust.json). Before an input is
 *  typed, only two questions are asked, whichever agy version drew the screen: does a dialog ask for
 *  an option, and does agy's input line hold a person's draft? The input line is found by its
 *  structure (the `>` row between two rules), wherever agy puts other panels around it.
 *  Upstream design: https://github.com/oats-project/oats/blob/47917be0cbb25935fec2957cf1835d3d8bbeb2b3/docs/design/2026-12-08-antigravity-harness.md
 */

// Rows made only of box-drawing characters (U+2500–U+257F) and whitespace, as normalizeScreen drops.
const RULE_ROW = /^[\s─-╿]*$/u;
/** The screen's rows that carry text, each with its whitespace collapsed and trimmed. */
const collapse = (row) => row.replace(/\s+/gu, " ").trim();
const textRows = (text) => String(text).split("\n").filter((row) => !RULE_ROW.test(row)).map(collapse);
const squeeze = (text) => text.replace(/\s+/gu, "");
const count = (text, part) => text.split(part).length - 1;

// One field of agy's status row: words of letters, digits and . ( ) - /, one space apart; a word
// that is a list ordinal ("1.") is never a field, so an option row can't pass as a status row.
const STATUS_WORD = "(?![0-9]+\\.(?: |$| ·))[A-Za-z0-9.()/-]+";
const STATUS_FIELD = `${STATUS_WORD}(?: ${STATUS_WORD})*`;
const STATUS_ROW = new RegExp(`^${STATUS_FIELD}(?: · ${STATUS_FIELD})*$`, "u");
/** Whether a row (whitespace collapsed) is agy's status row: " · "-separated fields (mode · model ·
 *  effort, painted in stages; agy 1.5.27 adds `2 task(s) · /tasks` while background tasks run), of
 *  letters, digits, spaces and . ( ) - / only. */
export const isAntigravityStatusRow = (row) => STATUS_ROW.test(row);

/** Validate the recorded workspace-trust entries: each `text` already normalized, holding the
 *  `{workspace}` placeholder once and one selection marker, `> `, immediately before the
 *  `selected` option, which is the first one; and a provenance row per capture. */
export function validateAntigravityTrustEntries(entries) {
  const bad = (entry, why) => { throw new Error(`antigravity trust entry ${JSON.stringify(entry?.id ?? null)}: ${why}`); };
  if (!Array.isArray(entries) || !entries.length) bad(null, "the list must be a non-empty array");
  const ids = new Set();
  for (const entry of entries) {
    if (typeof entry?.id !== "string" || !entry.id || ids.has(entry.id)) bad(entry, "needs a unique id");
    ids.add(entry.id);
    if (entry.kind !== "workspace-trust") bad(entry, "kind must be workspace-trust");
    if (typeof entry.text !== "string" || !entry.text || normalizeScreen(entry.text) !== entry.text) bad(entry, "text must be non-empty and already normalized");
    if (count(entry.text, "{workspace}") !== 1) bad(entry, "text must hold {workspace} exactly once");
    if (count(entry.text, ">") !== 1) bad(entry, "> must occur exactly once, as the selection marker");
    if (typeof entry.selected !== "string" || !entry.selected.startsWith("> ") || !entry.text.includes(entry.selected)) bad(entry, "selected must be the > option within text");
    const after = entry.text.slice(entry.text.indexOf(entry.selected) + entry.selected.length);
    if (!entry.options?.length || entry.options[0] !== entry.selected.slice(2) || entry.options.some((o) => typeof o !== "string" || !entry.text.includes(o))
      || !after.startsWith(` ${entry.options.slice(1).join(" ")}`)) bad(entry, "options must list the dialog's options in order, the selected one first");
    if (!Array.isArray(entry.provenance) || !entry.provenance.length
      || entry.provenance.some((p) => ["agyVersion", "platform", "capturedAt", "source"].some((k) => typeof p?.[k] !== "string" || !p[k]))) {
      bad(entry, "provenance must list captures, each with agyVersion, platform, capturedAt and source");
    }
  }
  return deepFreeze(entries);
}
function deepFreeze(value) {
  if (value && typeof value === "object") { for (const v of Object.values(value)) deepFreeze(v); Object.freeze(value); }
  return value;
}

/** The shipped entries: agy's workspace-trust question as recorded. A new agy wording is a new
 *  entry with its captured provenance, in a reviewed change. */
export const ANTIGRAVITY_TRUST_ENTRIES = validateAntigravityTrustEntries(
  JSON.parse(readFileSync(new URL("./launch-prompt-fixtures/antigravity-trust.json", import.meta.url), "utf8")).entries);

const withWorkspace = (entry, workspace) => entry.text.split("{workspace}").join(workspace);

/** Count the rows that show the exact workspace. An unwrapped path is one row.
 *  The recorded 80-column agy frame wraps at column 77. Use that layout for wrapped ASCII paths
 *  and compare each row verbatim. Other layouts have no path evidence for automatic confirmation. */
function workspaceRowCount(rows, workspace, width) {
  if (rows[0] === workspace) return 1;
  const columns = width - 3;
  if (!Number.isInteger(columns) || columns < 1 || !/^[\x20-\x7e]+$/u.test(workspace)) return 0;
  for (let offset = 0, row = 0; offset < workspace.length; offset += columns, row++) {
    if (rows[row] !== workspace.slice(offset, offset + columns)) return 0;
  }
  return Math.ceil(workspace.length / columns);
}

/** Match the captured trust dialog, preserving the displayed workspace path byte for byte.
 *  Whitespace tolerance applies to the surrounding prompt prose and the trailing status row. */
export function matchAntigravityTrust(text, { workspace, width, entries = ANTIGRAVITY_TRUST_ENTRIES } = {}) {
  if (typeof workspace !== "string" || !workspace.startsWith("/") || /[\p{C}\p{Zl}\p{Zp}]/u.test(workspace)) return null;
  const rows = String(text).split("\n");
  const titleRow = rows.findIndex(row => !RULE_ROW.test(row));
  if (titleRow < 0) return null;
  const pathStart = titleRow + (rows[titleRow + 1] === "" ? 2 : 1);
  const pathRows = workspaceRowCount(rows.slice(pathStart), workspace, width);
  if (!pathRows) return null;
  const afterWorkspace = rows.slice(pathStart + pathRows);
  // A printed whitespace-only row can continue a path that ends at the wrap
  // column. An empty separator has no printed characters.
  if (/^\s+$/u.test(afterWorkspace[0] ?? "")) return null;
  const promptRows = afterWorkspace.filter(row => !RULE_ROW.test(row));
  if (promptRows.length && isAntigravityStatusRow(collapse(promptRows.at(-1)))) promptRows.pop();
  const prompt = squeeze(promptRows.join(""));
  return entries.find((entry) => {
    const [title, wording] = entry.text.split(" {workspace} ");
    return entry.kind === "workspace-trust" && rows[titleRow] === title && wording && prompt === squeeze(wording);
  }) ?? null;
}

/** Text that, anywhere on the screen, says agy shows a dialog: a selector list's key hint, the
 *  trust question, and the permission dialog's words (docs/design/2026-12-08-antigravity-harness.md,
 *  section 2). Its session screen is never read where one shows. */
export const ANTIGRAVITY_DIALOG_MARKERS = Object.freeze([
  "↑/↓ Navigate",
  "Do you trust the contents of this project?",
  "Requesting permission for:",
  "Run this command?",
]);
export const hasAntigravityDialog = (text) => ANTIGRAVITY_DIALOG_MARKERS.some((marker) => String(text).includes(marker));

/** What agy's empty input line shows in each of its modes (auto, plan, accept-edits; the default
 *  mode shows nothing): the hint, not a person's draft. A hint in agy's form for a mode it adds
 *  later (`<Name> mode: … (shift+tab to cycle)`) is read the same way (MODE_HINT). */
export const ANTIGRAVITY_INPUT_HINTS = Object.freeze([
  "Auto mode: edits & safe commands auto-approved (shift+tab to cycle)",
  "Plan mode: research & plan only (shift+tab to cycle)",
  "Accept-edits mode: file edits auto-approved (shift+tab to cycle)",
]);
const MODE_HINT = /^[A-Z][A-Za-z-]* mode: [^\n]+ \(shift\+tab to cycle\)$/u;
/** The hint as a narrow pane shows it, whichever agy version draws it: wrapped over rows (its
 *  rows joined by a space, which may fall inside a word), or cut short and ended with `...` or
 *  `…` (agy 1.5.29 in a 67-column pane: `Auto mode: edits & safe commands auto-approved
 *  (shift+tab to ...`). Whitespace aside, the line is then a known hint, or the start of one that
 *  reaches at least past its mode's name (`Auto mode:`) followed by the cut mark. */
const CUT_MARK = /(?:\.\.\.|…)$/u;
const HINTS_SQUEEZED = ANTIGRAVITY_INPUT_HINTS.map(squeeze);
const isShownHint = (shown) => {
  const s = squeeze(shown);
  if (HINTS_SQUEEZED.includes(s)) return true;
  if (!CUT_MARK.test(s)) return false;
  const start = s.replace(CUT_MARK, "");
  return HINTS_SQUEEZED.some((hint) => hint.startsWith(start) && start.length > hint.indexOf(":"));
};
const isModeHint = (shown) => ANTIGRAVITY_INPUT_HINTS.includes(shown) || MODE_HINT.test(shown) || isShownHint(shown);
const IDLE_HINT = "? for shortcuts";
const WORKING_HINT = "esc to cancel";
const footerHint = (row, hint) => row === hint || row.startsWith(`${hint} `);
const isRuleRow = (row) => collapse(row) !== "" && RULE_ROW.test(row);
/** A rule row's width: its box-drawing characters, whitespace left out. */
const ruleWidth = (row) => [...row.replace(/\s+/gu, "")].length;

/** agy's input box on the screen → `{ above, below, rows, shown }`, or null when there is none: the
 *  lowest run of rows between two rule rows of the screen's full rule width whose first text row is
 *  the input line (`>`, alone or followed by a space). `above` and `below` are the indexes of its
 *  two rules among the screen's lines, `rows` its text rows (whitespace collapsed), and `shown` what
 *  the line holds, its rows joined, without the `>`. Found by that structure only: agy draws other
 *  panels between rules below it (1.5.27's background tasks, `● …` rows), none of which starts with
 *  `>`, and its conversation above it. A sent message in the conversation is a shorter rule (60
 *  columns in every capture) above its `> ` row, so both rules spanning the screen's widest rule
 *  tell the box from it when the box is not on the screen. (In a pane of 60 columns or fewer the
 *  two are as wide: a screen with no box then reads the last sent message as the box. That is a
 *  `draft`, which refuses, never a key; its paste look matches only that message's very text.) */
export function antigravityInputBox(text) {
  const lines = String(text).split("\n");
  const full = Math.max(0, ...lines.filter(isRuleRow).map(ruleWidth));
  let below = -1;
  for (let i = lines.length - 1; i >= 0; i--) {
    if (!isRuleRow(lines[i]) || ruleWidth(lines[i]) !== full) continue;
    if (below >= 0) {
      const rows = lines.slice(i + 1, below).map(collapse).filter(Boolean);
      if (rows.length && (rows[0] === ">" || rows[0].startsWith("> "))) {
        return { above: i, below, rows, shown: [rows[0].slice(1), ...rows.slice(1)].join(" ").trim() };
      }
    }
    below = i;
  }
  return null;
}
/** The screen's last text row (whitespace collapsed): agy's footer when it draws one. */
const lastTextRow = (text) => String(text).split("\n").map(collapse).filter(Boolean).at(-1) ?? "";

/** What agy's screen shows to an input about to be typed (`oats session input`, a scheduled wake;
 *  upstream Antigravity design, section 2). Two questions only:
 *  - `dialog`: a dialog asks for an option: its words show anywhere on the screen
 *    (ANTIGRAVITY_DIALOG_MARKERS);
 *  - `draft`: agy's input box (antigravityInputBox) holds anything but its mode's hint: a person is
 *    typing;
 *  - otherwise the input line is empty, and it takes the input: `idle` when the footer (the last
 *    text row) begins `? for shortcuts`, `working` when it begins `esc to cancel` (a turn runs; the
 *    line typed is queued as the next prompt), `empty` for any other footer;
 *  - null: no dialog and no input box on the screen (an overlay, the sign-in frame, another
 *    program), a screen the kernel does not recognise: nothing is typed until the box is back.
 *  An Enter typed on a dialog answers it with its preselected Yes, and a line typed on a draft is
 *  joined to it, so only `idle`, `working` and `empty` take an input. Nothing else on the screen,
 *  its panels, its status fields or agy's version, is a condition. */
export function antigravityScreenReading(text) {
  if (hasAntigravityDialog(text)) return "dialog";
  const box = antigravityInputBox(text);
  if (!box) return null;
  if (box.shown && !isModeHint(box.shown)) return "draft";
  const footer = lastTextRow(text);
  return footerHint(footer, IDLE_HINT) ? "idle" : footerHint(footer, WORKING_HINT) ? "working" : "empty";
}
/** Whether a reading lets an input's keys go:
 *  agy's input line is empty (or holds that input's own paste) and no dialog shows. */
export const antigravityTakesInput = (reading) => reading === "idle" || reading === "working" || reading === "empty" || reading === "pasted";

/** agy's session screen, for a start (lib/launch-prompts.mjs): the reading of a screen whose input
 *  line is empty and that shows no dialog (`idle`, `working` or `empty`), else null. */
export function antigravitySessionScreen(text) {
  const reading = antigravityScreenReading(text);
  return antigravityTakesInput(reading) ? reading : null;
}

// How agy shows a long paste in its input line instead of its text (seen live from 1.5.26: 30 lines,
// and 1500 characters on one line; 10 lines and 500 characters still show as text; 1.5.27 the same).
const PASTE_PLACEHOLDER = /^\[Pasted text #\d+ (?:\+(\d+) lines|(\d+) chars)\]$/u;
/** Read the pane after tmux attempts a paste. Retention requires the visible input box to hold
 *  this text or its recognized placeholder. A dialog outside that box prevents Enter even when
 *  the box still proves the text is there. */
export function readAntigravityPaste(text, pasted) {
  if (typeof text !== "string") return { reading: null, retained: false };
  const box = antigravityInputBox(text);
  const fallback = { reading: antigravityScreenReading(text), retained: false };
  if (!box) return fallback;
  const shown = box.shown;
  const placeholder = shown.match(PASTE_PLACEHOLDER);
  const textLines = pasted.split("\n"), count = placeholder ? Number(placeholder[1] ?? placeholder[2]) : NaN;
  const ours = (squeeze(shown) === squeeze(pasted) && squeeze(pasted) !== "")
    || (placeholder !== null && (placeholder[1] !== undefined ? [textLines.length, textLines.at(-1) === "" ? textLines.length - 1 : -1].includes(count) : [pasted.length, [...pasted].length].includes(count)));
  if (!ours) return fallback;
  // The paste's own words are not agy's: a text that quotes a dialog's words is judged by the rest
  // of the screen, the input box left out.
  const lines = text.split("\n");
  const dialog = hasAntigravityDialog(lines.filter((_, i) => i <= box.above || i >= box.below).join("\n"));
  return { reading: dialog ? "dialog" : "pasted", retained: true };
}
/** A reading (antigravityScreenReading) in the words of `oats session inspect`'s `state`, which a
 *  session provider's home already answers: a dialog or a draft is `blocked`; an empty input line
 *  above a footer agy is not known to draw (`empty`), and a screen with no input line, are
 *  `unknown`, as every other tmux home reads. */
export const antigravityInspectState = (reading) => (reading === "dialog" || reading === "draft" ? "blocked" : reading === "idle" || reading === "working" ? reading : "unknown");

/** What a non-matching screen differed in, against the nearest trust entry (its `{workspace}`
 *  replaced): bounded snippets of the normalized texts, as devChannelDifference gives. */
export function antigravityTrustDifference(text, { workspace, entries = ANTIGRAVITY_TRUST_ENTRIES } = {}) {
  return devChannelDifference(text, entries.map((entry) => ({ id: entry.id, text: normalizeScreen(withWorkspace(entry, workspace ?? "{workspace}")) })));
}

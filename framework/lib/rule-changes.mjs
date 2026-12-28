/** lib/rule-changes.mjs — what changed in a home's rules, for the agent that runs in it (feature
 *  live-rules, docs/upgrading.md "New rules while an agent runs"). A leaf: it reads and writes nothing.
 *
 *  The rules are the home's AGENTS.md. It is read as parts: a heading with the text under it, up to the
 *  next heading, inside its block (the soul's body, or one capability's text, between the kernel's
 *  markers). Two versions are compared part by part, and inside a part item by item (a paragraph, a
 *  point of a list, a row of a table, a fenced block), by their words: a text that is only wrapped in
 *  another way did not change. */

/** Above this many tokens a change is not written whole: the notice names its parts (renderChanges). */
export const NOTICE_TOKENS = 8_000;
/** A text's size in tokens, roughly: four characters each. */
export const tokensOf = (text) => Math.ceil(text.length / 4);
/** The largest part, in items, that is compared item by item; a larger one is told whole. */
const ITEMS_MAX = 1_000;

const MARKER = /^<!-- (\/?)oats:(\S+?)(?: src=.*)? -->$/;
const HEADING = /^(#{1,6})\s+(.*?)\s*#*\s*$/;
const FENCE = /^\s*(`{3,}|~{3,})/;
const words = (text) => text.replace(/\s+/g, " ").trim();

/** Each line of `text` with whether it is inside a fenced block (its fences included). */
function fenced(text) {
  let open = null;
  return text.split("\n").map((line) => {
    const mark = FENCE.exec(line)?.[1];
    if (open) {
      if (mark && mark[0] === open[0] && mark.length >= open.length && line.trim() === mark) open = null;
      return { line, code: true };
    }
    if (mark) open = mark;
    return { line, code: Boolean(mark) };
  });
}

/** The parts of a rule text, in order → `[{ from, path, text }]`. `from`: the capability whose text it
 *  is, or null for the soul's own. `path`: its heading, after the headings above it in the same block. */
export function ruleParts(text) {
  const parts = [];
  let from = null, path = [], lines = [];
  const close = () => {
    const body = lines.join("\n").trim();
    if (body || path.length) parts.push({ from, path: path.map((h) => h.title), text: body });
    lines = [];
  };
  for (const { line, code } of fenced(text)) {
    const marker = code ? null : MARKER.exec(line);
    if (marker) {
      close();
      path = [];
      from = marker[1] ? null : marker[2].replace(/^capability:/, "");
      continue;
    }
    const heading = code ? null : HEADING.exec(line);
    if (!heading) { lines.push(line); continue; }
    close();
    path = [...path.filter((h) => h.level < heading[1].length), { level: heading[1].length, title: heading[2] }];
  }
  close();
  // A heading with nothing under it says nothing by itself: its own parts carry its name.
  return parts.filter((part, i) => part.text || !(parts[i + 1] && parts[i + 1].path.length > part.path.length));
}

/** A part's items: what is compared inside it. */
function itemsOf(text) {
  const items = [];
  let item = [], wasCode = false;
  const close = () => { if (item.some((l) => l.trim())) items.push(item.join("\n").replace(/^\n+|\s+$/g, "")); item = []; };
  for (const { line, code } of fenced(text)) {
    if (code !== wasCode) close();
    else if (!code && (!line.trim() || /^\s*(?:[-*+]|\d+[.)])\s/.test(line) || /^\s*\|/.test(line))) close();
    wasCode = code;
    item.push(line);
  }
  close();
  return items;
}

/** What a changed part lost and what it got: the items of each side that the other does not have, in
 *  order (the longest common sequence of the two stays). */
function itemChanges(before, after) {
  const a = itemsOf(before), b = itemsOf(after);
  if (a.length > ITEMS_MAX || b.length > ITEMS_MAX) return { was: before, now: after };
  const x = a.map(words), y = b.map(words);
  const common = Array.from({ length: x.length + 1 }, () => new Uint32Array(y.length + 1));
  for (let i = x.length - 1; i >= 0; i--) for (let j = y.length - 1; j >= 0; j--) common[i][j] = x[i] === y[j] ? common[i + 1][j + 1] + 1 : Math.max(common[i + 1][j], common[i][j + 1]);
  const was = [], now = [];
  let i = 0, j = 0;
  while (i < x.length || j < y.length) {
    if (i < x.length && j < y.length && x[i] === y[j]) { i++; j++; }
    else if (j >= y.length || (i < x.length && common[i + 1][j] >= common[i][j + 1])) was.push(a[i++]);
    else now.push(b[j++]);
  }
  // The same points in another order say the same.
  if (was.length === now.length && [...was].map(words).sort().join("\0") === [...now].map(words).sort().join("\0")) return null;
  return { was: was.join("\n"), now: now.join("\n") };
}

/** Pairs each part of `before` with its part of `after` → `{ pairs, gone, added }`: first the parts
 *  whose whole path and text agree, then a part that only moved (the same heading and words elsewhere),
 *  then the same path, then the same heading. */
function pairParts(before, after) {
  const left = new Set(before), right = new Set(after), pairs = [];
  const title = (part) => part.path.at(-1) ?? "";
  const by = (key) => {
    const open = new Map();
    for (const part of right) { const k = key(part); if (!open.has(k)) open.set(k, []); open.get(k).push(part); }
    for (const part of left) {
      const to = open.get(key(part))?.shift();
      if (!to) continue;
      left.delete(part); right.delete(to); pairs.push([part, to]);
    }
  };
  const path = (part) => [part.from ?? "", ...part.path].join("\0");
  by((part) => `${path(part)}\0${words(part.text)}`);
  by((part) => `${title(part)}\0${words(part.text)}`);
  by(path);
  by((part) => (title(part) ? `${part.from ?? ""}\0${title(part)}` : Symbol("no heading")));
  return { pairs, gone: [...left], added: [...right] };
}

/** What changed between two rule texts → `[{ kind, from, path, was?, now? }]`: `gone` (with the text it
 *  had), `changed` (the items it lost and got) and `new`, each in the order of its text. */
export function ruleChanges(before, after) {
  const old = ruleParts(before), current = ruleParts(after);
  const { pairs, gone, added } = pairParts(old, current);
  const changed = [];
  for (const [a, b] of pairs) {
    if (words(a.text) === words(b.text)) continue;
    const items = itemChanges(a.text, b.text);
    if (items) changed.push({ kind: "changed", from: b.from, path: b.path, ...items, at: current.indexOf(b) });
  }
  changed.sort((a, b) => a.at - b.at);
  return [
    ...old.filter((p) => gone.includes(p)).map((p) => ({ kind: "gone", from: p.from, path: p.path, was: p.text })),
    ...changed.map(({ at, ...row }) => row),
    ...current.filter((p) => added.includes(p)).map((p) => ({ kind: "new", from: p.from, path: p.path, now: p.text })),
  ];
}

/** What changed between two lists of skills (`{ name: digest }`) → `[{ kind, name }]`. */
export function skillChanges(before, after) {
  const names = [...new Set([...Object.keys(before), ...Object.keys(after)])].sort();
  return names.flatMap((name) => (!Object.hasOwn(before, name) ? [{ kind: "new", name }]
    : !Object.hasOwn(after, name) ? [{ kind: "gone", name }]
      : before[name] !== after[name] ? [{ kind: "changed", name }] : []));
}

const quoted = (text) => text.split("\n").map((line) => (line ? `> ${line}` : ">")).join("\n");
const nameOf = ({ path, from }) => `"${path.join(" > ") || "the first lines"}"${from ? ` (${from})` : ""}`;

/** The notice's text of the changes, "" for none. `rulesFile`: the home's rule text. `skillFile(name)`:
 *  a skill's file. Above `limit` tokens it names the parts and holds none of their text. */
export function renderChanges({ rules, skills }, { rulesFile, skillFile, limit = NOTICE_TOKENS }) {
  if (!rules.length && !skills.length) return "";
  const skillLines = skills.map(({ kind, name }) => (kind === "gone" ? `- The skill ${name} is gone.`
    : kind === "new" ? `- New skill ${name}: ${skillFile(name)}`
      : `- The skill ${name} changed: read ${skillFile(name)} again before you use it.`));
  const skillText = skillLines.length ? `SKILLS\n${skillLines.join("\n")}` : "";
  const told = rules.map((row) => {
    if (row.kind === "gone") return `NO LONGER HOLDS: ${nameOf(row)}\n${quoted(row.was)}`;
    if (row.kind === "new") return `NEW: ${nameOf(row)}\n${quoted(row.now)}`;
    return [`CHANGED: ${nameOf(row)}`, ...(row.was ? [row.now ? "It was:" : "This no longer holds:", quoted(row.was)] : []), ...(row.now ? [row.was ? "It is now:" : "This is new in it:", quoted(row.now)] : [])].join("\n");
  });
  const whole = [...told, skillText].filter(Boolean).join("\n\n");
  if (tokensOf(whole) <= limit) return whole;
  const names = (kind) => rules.filter((row) => row.kind === kind).map((row) => `- ${nameOf(row)}`).join("\n");
  const gone = names("gone"), read = [names("changed"), names("new")].filter(Boolean).join("\n");
  return [
    "The change is too long to stand here whole. These are the names of its parts.",
    gone && `NO LONGER HOLDS, not one word of it:\n${gone}`,
    read && `CHANGED OR NEW. Read these parts in ${rulesFile} now, before you do anything else:\n${read}`,
    skillText,
  ].filter(Boolean).join("\n\n");
}

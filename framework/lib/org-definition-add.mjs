// A permanent agent's entry, written into the text of an aweb-org.yaml: for `aweb spawn ... --permanent NAME`, which
// adds an entry that is missing by its owner's yes. Everything else in the file stays as it is, byte by byte, its
// comments too.
import { isDeepStrictEqual } from "node:util";
import { isMap, parseDocument } from "yaml";
import { parseOrgDefinition } from "./org-definition.mjs";

/** The text of `source` with `agent`, `{ name, soul, owner }`, added to the permanent agents of `team`. →
 *  `{ source, problems }`: null and why where the file with it would not be valid, or where its form is one that this
 *  does not add to (then `problems` is empty). */
export function addPermanentAgent(source, team, agent) {
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(source), before = parseOrgDefinition(source);
  if (!before.valid) return { source: null, problems: before.problems };
  const added = withEntry(text, team, agent);
  if (added === null) return { source: null, problems: [] };
  const after = parseOrgDefinition(Buffer.from(added));
  if (!after.valid) return { source: null, problems: after.problems };
  // What is written is this entry and nothing else, whatever the file's form.
  const rest = structuredClone(after.definition), agents = rest.teams.find((row) => row.name === team)?.permanentAgents ?? [];
  const at = agents.findIndex((row) => row.name === agent.name), entry = at < 0 ? null : agents.splice(at, 1)[0];
  const same = entry?.soul === agent.soul && entry.owner === agent.owner && isDeepStrictEqual(rest, before.definition);
  return { source: same ? added : null, problems: [] };
}

function withEntry(text, team, { name, soul, owner }) {
  const row = parseDocument(text).getIn(["teams", team], true);
  if (!isMap(row) || row.items.length === 0) return null;
  const agents = row.get("permanent-agents", true), flow = `{soul: ${soul}, owner: ${owner}}`;
  if (agents === undefined) {
    return row.flow
      ? inFlow(text, row, `permanent-agents: {${name}: ${flow}}`)
      : below(text, row, (indent) => [`${indent}permanent-agents:`, `${indent}  ${name}: ${flow}`]);
  }
  if (!isMap(agents)) return null;
  if (agents.flow) return inFlow(text, agents, `${name}: ${flow}`);
  return agents.items.length ? below(text, agents, (indent) => [`${indent}${name}: ${flow}`]) : null;
}

/** `entry` as the last one of the flow mapping `map`: {a: 1} → {a: 1, entry}. */
function inFlow(text, map, entry) {
  const last = map.items.at(-1), end = last ? (last.value ?? last.key).range[1] : map.range[0] + 1;
  return `${text.slice(0, end)}${last ? ", " : ""}${entry}${text.slice(end)}`;
}

/** The lines that `lines` makes of the entries' indent, below the last entry of the block mapping `map`. */
function below(text, map, lines) {
  const start = map.items[0].key.range[0], indent = text.slice(text.lastIndexOf("\n", start - 1) + 1, start);
  if (!/^ *$/.test(indent)) return null;
  const last = map.items.at(-1);
  let end = (last.value ?? last.key).range[1];
  if (text[end - 1] !== "\n") end = text.indexOf("\n", end) + 1 || text.length;
  const head = text.slice(0, end);
  return `${head}${head.endsWith("\n") ? "" : "\n"}${lines(indent).join("\n")}\n${text.slice(end)}`;
}

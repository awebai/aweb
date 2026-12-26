// A permanent agent's entry, taken out of the text of an aweb-org.yaml, with the automations that run it: for
// `aweb retire NAME --for-good`, by its owner's yes. Everything else in the file stays as it is, byte by byte.
import { isDeepStrictEqual } from "node:util";
import { isMap, parseDocument } from "yaml";
import { parseOrgDefinition } from "./org-definition.mjs";

/** The text of `source` without the permanent agent `name` of `team` and without the automations there that run it. →
 *  `{ source, automations, problems }`: `automations` are their names. The source is null and `problems` say why where
 *  the file is not valid, or are empty where its form is one that this does not take the entry from. */
export function removePermanentAgent(source, team, name) {
  let text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(source);
  const before = parseOrgDefinition(source);
  if (!before.valid) return { source: null, automations: [], problems: before.problems };
  const wanted = structuredClone(before.definition), row = wanted.teams.find((row) => row.name === team);
  const runs = (automation) => automation.permanentAgent === name;
  const automations = (row?.automations ?? []).filter(runs).map((automation) => automation.id);
  if (!row?.permanentAgents?.some((agent) => agent.name === name)) return { source: null, automations: [], problems: [] };
  row.permanentAgents = row.permanentAgents.filter((agent) => agent.name !== name);
  if (row.automations) row.automations = row.automations.filter((automation) => !runs(automation));
  for (const [list, entry] of [...automations.map((automation) => ["automations", automation]), ["permanent-agents", name]]) {
    text = without(text, ["teams", team, list], entry);
    if (text === null) return { source: null, automations, problems: [] };
  }
  const after = parseOrgDefinition(Buffer.from(text));
  if (!after.valid) return { source: null, automations, problems: after.problems };
  return { source: isDeepStrictEqual(after.definition, wanted) ? text : null, automations, problems: [] };
}

/** `text` without the entry `name` of the mapping at `path`, and without that mapping when it was the only one. */
function without(text, path, name) {
  const map = parseDocument(text).getIn(path, true);
  if (!isMap(map)) return null;
  if (map.items.length === 1) return path.length > 1 ? without(text, path.slice(0, -1), path.at(-1)) : null;
  const at = map.items.findIndex((pair) => pair.key.value === name);
  if (at < 0) return null;
  const { key, value } = map.items[at], start = key.range[0], end = (value ?? key).range[1];
  if (map.flow) {
    const next = map.items[at + 1], last = map.items[at - 1];
    return next ? text.slice(0, start) + text.slice(next.key.range[0]) : text.slice(0, (last.value ?? last.key).range[1]) + text.slice(end);
  }
  const line = text.lastIndexOf("\n", start - 1) + 1;
  if (!/^ *$/.test(text.slice(line, start))) return null;
  return text.slice(0, line) + text.slice(text[end - 1] === "\n" ? end : text.indexOf("\n", end) + 1 || text.length);
}

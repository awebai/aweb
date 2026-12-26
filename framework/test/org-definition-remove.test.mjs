import "../scripts/test-file-tmpdir.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { addPermanentAgent } from "../lib/org-definition-add.mjs";
import { removePermanentAgent } from "../lib/org-definition-remove.mjs";

const OWNER = "did:aw:36BhQPTiSs6zPR3yMoBoPQ5zJQXL";
const entry = (name) => `${name}: {soul: reviewer, owner: ${OWNER}}`;
const file = (crew) => `# Acme\norganization: acme.test   # ours\n\nteams:\n  admin: {}\n${crew}`;
const remove = (crew) => removePermanentAgent(Buffer.from(file(crew)), "crew", "librarian");
const daily = (name) => `{permanent-agent: ${name}, runs: build-1, schedule: "0 9 * * *"}`;
const machines = "    machines: {build-1: {}}\n";

test("a permanent agent's entry goes with the automations that run it, and nothing else in the file changes", () => {
  const head = `  crew:\n    souls: [reviewer]   # who works here\n${machines}`, tail = "  # The other team\n  other: {souls: [reviewer]}\n";
  for (const [what, before, want, automations] of [
    ["the only one", `${head}    permanent-agents:\n      ${entry("librarian")}\n`, head, []],
    ["the first of two", `${head}    permanent-agents:\n      ${entry("librarian")}\n      ${entry("scribe")}   # writes\n`, `${head}    permanent-agents:\n      ${entry("scribe")}   # writes\n`, []],
    ["the last of two, on several lines", `${head}    permanent-agents:\n      ${entry("scribe")}\n      librarian:\n        soul: reviewer\n        owner: ${OWNER}\n`, `${head}    permanent-agents:\n      ${entry("scribe")}\n`, []],
    ["in braces, the first", `  crew: {souls: [reviewer], permanent-agents: {${entry("librarian")}, ${entry("scribe")}}}\n`, `  crew: {souls: [reviewer], permanent-agents: {${entry("scribe")}}}\n`, []],
    ["in braces, the last", `  crew: {souls: [reviewer], permanent-agents: {${entry("scribe")}, ${entry("librarian")}}}\n`, `  crew: {souls: [reviewer], permanent-agents: {${entry("scribe")}}}\n`, []],
    ["in braces, the only one", `  crew: {souls: [reviewer], permanent-agents: {${entry("librarian")}}}\n`, "  crew: {souls: [reviewer]}\n", []],
    ["its only automation", `${head}    permanent-agents:\n      ${entry("librarian")}\n    automations:\n      desk: ${daily("librarian")}\n`, head, ["desk"]],
    ["two of three automations", `${head}    automations:\n      desk: ${daily("librarian")}\n      notes: ${daily("scribe")}\n      books: ${daily("librarian")}\n    permanent-agents:\n      ${entry("librarian")}\n      ${entry("scribe")}\n`,
      `${head}    automations:\n      notes: ${daily("scribe")}\n    permanent-agents:\n      ${entry("scribe")}\n`, ["desk", "books"]],
  ]) {
    for (const rest of ["", tail]) assert.deepEqual(remove(before + rest), { source: file(want + rest), automations, problems: [] }, what);
  }
});

test("what was added is taken out again to the byte, and an agent that is not there changes nothing", () => {
  for (const crew of ["  crew: {souls: [reviewer]}\n", "  crew:\n    souls: [reviewer]\n"]) {
    const added = addPermanentAgent(Buffer.from(file(crew)), "crew", { name: "librarian", soul: "reviewer", owner: OWNER });
    assert.equal(removePermanentAgent(Buffer.from(added.source), "crew", "librarian").source, file(crew));
  }
  assert.deepEqual(remove("  crew: {souls: [reviewer]}\n"), { source: null, automations: [], problems: [] });
  assert.deepEqual(remove("  other: {souls: [reviewer]}\n"), { source: null, automations: [], problems: [] });
  assert.equal(remove("  crew: {souls: reviewer}\n").source, null);
});

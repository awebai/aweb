import "../scripts/test-file-tmpdir.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { addPermanentAgent } from "../lib/org-definition-add.mjs";

const OWNER = "did:aw:36BhQPTiSs6zPR3yMoBoPQ5zJQXL";
const agent = { name: "librarian", soul: "reviewer", owner: OWNER }, entry = `librarian: {soul: reviewer, owner: ${OWNER}}`;
const file = (crew) => `# Acme\norganization: acme.test   # ours\n\nteams:\n  admin: {}\n${crew}`;
const add = (crew, which = agent) => addPermanentAgent(Buffer.from(file(crew)), "crew", which);

test("a permanent agent's entry is added, and nothing else in the file changes", () => {
  const after = "  # The other team\n  other: {souls: [reviewer]}\n", other = `scribe: {soul: reviewer, owner: ${OWNER}}`;
  for (const [what, before, want] of [
    ["the file of org create", "  crew: {souls: [reviewer]}\n", `  crew: {souls: [reviewer], permanent-agents: {${entry}}}\n`],
    ["a block, a comment on its last line", "  crew:\n    souls: [reviewer]   # who works here\n", `  crew:\n    souls: [reviewer]   # who works here\n    permanent-agents:\n      ${entry}\n`],
    ["a block that ends in a deeper one", "  crew:\n    souls: [reviewer]\n    machines:\n      build-1: {}\n", `  crew:\n    souls: [reviewer]\n    machines:\n      build-1: {}\n    permanent-agents:\n      ${entry}\n`],
    ["below another agent", `  crew:\n    permanent-agents:\n      ${other}\n    souls: [reviewer]\n`, `  crew:\n    permanent-agents:\n      ${other}\n      ${entry}\n    souls: [reviewer]\n`],
    ["below one of several lines", `  crew:\n    souls: [reviewer]\n    permanent-agents:\n        scribe:\n          soul: reviewer\n          owner: ${OWNER}\n`, `  crew:\n    souls: [reviewer]\n    permanent-agents:\n        scribe:\n          soul: reviewer\n          owner: ${OWNER}\n        ${entry}\n`],
    ["none yet, in braces", "  crew:\n    souls: [reviewer]\n    permanent-agents: {}\n", `  crew:\n    souls: [reviewer]\n    permanent-agents: {${entry}}\n`],
    ["beside another, in braces", `  crew: {permanent-agents: {${other}}, souls: [reviewer]}\n`, `  crew: {permanent-agents: {${other}, ${entry}}, souls: [reviewer]}\n`],
  ]) {
    for (const rest of ["", after]) assert.deepEqual(add(before + rest), { source: file(want + rest), problems: [] }, what);
  }
  assert.equal(add("  crew:\n    souls: [reviewer]").source, file(`  crew:\n    souls: [reviewer]\n    permanent-agents:\n      ${entry}\n`), "no line end at the end");
});

test("an entry that would not be valid, or a form that it is not added to, writes nothing", () => {
  const not = add("  crew: {souls: [other]}\n");
  assert.equal(not.source, null);
  assert.match(not.problems[0].message, /team crew does not offer/);
  assert.equal(add(`  crew: {souls: [reviewer], permanent-agents: {${entry}}}\n`).source, null, "a name that is there");
  assert.equal(add("  other: {souls: [reviewer]}\n").source, null, "no such team");
});

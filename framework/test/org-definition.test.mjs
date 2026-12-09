import test from "node:test";
import assert from "node:assert/strict";
import { PROBLEM_LIMIT, parseOrgDefinition } from "../lib/org-definition.mjs";

const OWNER = "did:aw:pEbmSWqJdBuPadRGm8tDY4USQK";
const parse = (text) => parseOrgDefinition(Buffer.from(text, "utf8"));
const team = (lines, rest = "") => `organization: acme.com\n${rest}teams:\n  admin: {}\n  product:\n${lines}`;
const reasons = (text) => parse(text).problems.map((p) => `${p.code} ${p.reason} ${p.pointer}`);

test("the file `aweb org create` writes is valid", () => {
  const starter = "# Acme\norganization: acme.com\nrepositories: []\npackages: {}\ndefaults:\n  capabilities: []\nrules:\n  every-agent-answers-to-a-person: true\nteams:\n  admin: {}\n";
  assert.deepEqual(parse(starter), {
    orgDefinitionApi: 1, valid: true, problems: [],
    definition: {
      schemaVersion: 1, organization: "acme.com", everyAgentAnswersToAPerson: true,
      repositories: [], packages: [], defaultCapabilities: [],
      teams: [{ name: "admin", teamId: "admin:acme.com", repositories: [], souls: [], machines: [], permanentAgents: [], automations: [], operations: [] }],
    },
  });
});

test("every field is read, and the rule defaults to true", () => {
  const { valid, problems, definition } = parse(`schemaVersion: 1
organization: acme.com
repositories: [git:github.com/acme/souls]
packages: { oats.okf: v6.0.0 }
defaults: { capabilities: [knowledge] }
teams:
  admin: {}
  product:
    repositories: [git:github.com/acme/product]
    souls: [engineer, oats.okf/maintainer]
    machines: { build-1: {} }
    permanent-agents:
      librarian: { soul: oats.okf/maintainer, owner: "${OWNER}" }
    operations: [teams.rotate]
`);
  assert.deepEqual(problems, []);
  assert.equal(valid, true);
  assert.equal(definition.everyAgentAnswersToAPerson, true);
  assert.deepEqual(definition.packages, [{ id: "oats.okf", version: "v6.0.0" }]);
  assert.deepEqual(definition.defaultCapabilities, ["knowledge"]);
  assert.deepEqual(definition.teams[1], {
    name: "product", teamId: "product:acme.com", repositories: ["git:github.com/acme/product"],
    souls: ["engineer", "oats.okf/maintainer"], machines: [{ id: "build-1" }],
    permanentAgents: [{ name: "librarian", address: "acme.com/librarian", soul: "oats.okf/maintainer", owner: OWNER }],
    automations: [], operations: ["teams.rotate"],
  });
});

test("teams, machines, agents and packages keep the file's order, integer-like names included", () => {
  const { definition } = parse(`organization: acme.com
packages: { "10": v1, "2": v1 }
rules: { every-agent-answers-to-a-person: false }
teams:
  "10":
    souls: [s]
    machines: { "20": {}, "3": {} }
    permanent-agents: { "9": { soul: s }, "1": { soul: s } }
  "2": {}
  admin: {}
`);
  assert.deepEqual(definition.teams.map((t) => t.name), ["10", "2", "admin"]);
  assert.deepEqual(definition.teams[0].machines.map((m) => m.id), ["20", "3"]);
  assert.deepEqual(definition.teams[0].permanentAgents.map((a) => [a.name, a.owner]), [["9", null], ["1", null]]);
  assert.deepEqual(definition.packages.map((p) => p.id), ["10", "2"]);
});

test("a refusal names the place and its line, and carries no definition", () => {
  const result = parse("organization: acme.com\nteams:\n  admin: {}\n  Product: {}\n");
  assert.deepEqual(Object.keys(result), ["orgDefinitionApi", "valid", "problems"]);
  assert.equal(result.valid, false);
  assert.equal(result.problems.length, 1);
  const [{ message, ...problem }] = result.problems;
  assert.deepEqual(problem, { code: "E_ORG_SCHEMA", reason: "pattern", pointer: "/teams/Product", line: 4 });
  assert.match(message, /Product/);
});

for (const [name, text, expected] of [
  ["another version", "schemaVersion: 2\norganization: acme.com\nteams: { admin: {} }\n", "E_ORG_SCHEMA version-unsupported /schemaVersion"],
  ["no organization", "teams: { admin: {} }\n", "E_ORG_SCHEMA required "],
  ["no teams", "organization: acme.com\n", "E_ORG_SCHEMA required "],
  ["an empty teams map", "organization: acme.com\nteams: {}\n", "E_ORG_SCHEMA required /teams"],
  ["a domain that is not canonical", "organization: Acme.com\nteams: { admin: {} }\n", "E_ORG_SCHEMA pattern /organization"],
  ["a list of people", "organization: acme.com\npeople: [ana]\nteams: { admin: {} }\n", "E_ORG_SCHEMA unknown-key /people"],
  ["people in a team", team("    people: [ana]\n"), "E_ORG_SCHEMA unknown-key /teams/product/people"],
  ["a sandbox", team("    machines: { m: { sandboxes: {} } }\n"), "E_ORG_SCHEMA phase-2-unsupported /teams/product/machines/m/sandboxes"],
  ["a machine id with a space", team('    machines: { "build 1": {} }\n'), "E_ORG_SCHEMA pattern /teams/product/machines/build 1"],
  ["a team that is not a map", "organization: acme.com\nteams:\n  admin:\n", "E_ORG_SCHEMA type /teams/admin"],
  ["a repository with a revision", team("", "repositories: [\"git:github.com/acme/x@main\"]\n").replace("  product:\n", ""), "E_ORG_SCHEMA pattern /repositories/0"],
  ["a package version the catalog cannot name", team("", "packages: { oats.okf: newest }\n").replace("  product:\n", ""), "E_ORG_SCHEMA pattern /packages/oats.okf"],
  ["a repeated soul", team("    souls: [a, a]\n"), "E_ORG_SCHEMA duplicate /teams/product/souls/1"],
  ["an operation in two teams", "organization: acme.com\nteams:\n  admin: { operations: [teams.rotate] }\n  b: { operations: [teams.rotate] }\n", "E_ORG_SCHEMA operation_duplicate /teams/b/operations/0"],
  ["an operation with one segment", team("    operations: [rotate]\n"), "E_ORG_SCHEMA pattern /teams/product/operations/0"],
  ["an agent with no owner", team("    souls: [s]\n    permanent-agents: { a: { soul: s } }\n"), "E_ORG_SCHEMA owner-required /teams/product/permanent-agents/a"],
  ["an owner that is not a did:aw", team("    souls: [s]\n    permanent-agents: { a: { soul: s, owner: ana } }\n"), "E_ORG_SCHEMA pattern /teams/product/permanent-agents/a/owner"],
  ["an agent whose soul the team does not offer", team(`    permanent-agents: { a: { soul: s, owner: "${OWNER}" } }\n`), "E_ORG_SCHEMA reference /teams/product/permanent-agents/a/soul"],
  ["one agent in two teams", `organization: acme.com\nteams:\n  admin: { souls: [s], permanent-agents: { a: { soul: s, owner: "${OWNER}" } } }\n  b: { souls: [s], permanent-agents: { a: { soul: s, owner: "${OWNER}" } } }\n`, "E_ORG_SCHEMA permanent-agent-duplicate /teams/b/permanent-agents/a"],
  ["an automation", team("    automations: { nightly: { soul: s } }\n"), "E_ORG_SCHEMA automations-unsupported /teams/product/automations/nightly"],
]) test(`${name} is refused`, () => assert.deepEqual(reasons(text), [expected]));

test("what cannot be decoded has no place: bad YAML, JSON, an alias, a repeated key, too many bytes", () => {
  for (const [text, code, reason] of [
    ["a:\n  b: 1\n c: 2\n", "E_ORG_DECODE", null],
    ['{"organization": "acme.com"}', "E_ORG_DECODE", "yaml-required"],
    ["organization: &a acme.com\nteams: { admin: {} }\n", "E_ORG_DECODE", null],
    ["organization: a.com\norganization: b.com\n", "E_ORG_DECODE", null],
    ["#".repeat(1024 * 1024 + 1), "E_ORG_LIMIT", null],
  ]) {
    const { problems } = parse(text);
    assert.equal(problems.length, 1);
    const { message, ...problem } = problems[0];
    assert.deepEqual(problem, { code, reason, pointer: null, line: null });
    assert.ok(message);
  }
  assert.equal(parseOrgDefinition(Buffer.from([0x61, 0xff])).problems[0].code, "E_ORG_DECODE");
});

test("at most 64 problems are listed, the last saying there are more", () => {
  const unknown = (n) => parse(`organization: acme.com\nteams: { admin: {} }\n${Array.from({ length: n }, (_, i) => `x${i}: 1\n`).join("")}`).problems;
  assert.equal(PROBLEM_LIMIT, 64);
  assert.equal(unknown(64).length, 64);
  assert.equal(unknown(64).at(-1).reason, "unknown-key");
  const cut = unknown(65);
  assert.equal(cut.length, 64);
  assert.equal(cut[62].reason, "unknown-key");
  const { message, ...last } = cut[63];
  assert.deepEqual(last, { code: "E_ORG_LIMIT", reason: "problems-truncated", pointer: null, line: null });
});

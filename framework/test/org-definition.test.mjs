import "../scripts/test-file-tmpdir.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { parseOrgDefinition } from "../lib/org-definition.mjs";

const ownerDID = "did:aw:2CiZ88hVF4JuQim8nnSuyeiV2HF2";
// As `aweb org check` reads a file; one that was applied is read in org-automations.test.mjs.
const parse = (text) => parseOrgDefinition(Buffer.from(text, "utf8"), { written: true });

test("the file `aweb org create` writes is valid", () => {
  assert.deepEqual(parse(`# Acme
organization: acme.com
repositories: []
packages: {}
defaults:
  capabilities: []
rules:
  every-agent-answers-to-a-person: true
  # Each computer of the organization tells the service of an agent's team.
  report-agents: true
teams:
  admin: {}
`), {
    valid: true, problems: [],
    definition: {
      organization: "acme.com", everyAgentAnswersToAPerson: true, reportAgents: true, reportAutomations: false, repositories: [], packages: [], defaultCapabilities: [],
      teams: [{ name: "admin", teamId: "admin:acme.com", repositories: [], souls: [], machines: [], permanentAgents: [], automations: [], operations: [] }],
    },
  });
});

test("a file that does not say report-agents says no, and nothing but true or false is taken", () => {
  const file = (rules) => parse(`organization: acme.com\n${rules}teams:\n  admin: {}\n`);
  assert.equal(file("").definition.reportAgents, false);
  assert.equal(file("rules:\n  report-agents: false\n").definition.reportAgents, false);
  // A yes to the agents is none to the automations; whoever turns the agents off has a file that still reads.
  assert.equal(file("rules:\n  report-agents: true\n").definition.reportAutomations, false);
  assert.equal(file("rules:\n  report-agents: false\n  report-automations: true\n").definition.reportAutomations, true);
  assert.equal(file("rules:\n  report-automations: \"yes\"\n").valid, false);
  const { valid, problems } = file("rules:\n  report-agents: \"yes\"\n");
  assert.equal(valid, false);
  assert.equal(problems[0].pointer, "/rules/report-agents");
});

test("every field is read", () => {
  const { valid, problems, definition } = parse(`organization: oats.example
repositories:
  - github.com/oats/oats
  - git:github.com/oats/internal
packages:
  oats.okf: git:github.com/oats/okf@0123456789abcdef0123456789abcdef01234567
defaults:
  capabilities: [knowledge, tasks]
teams:
  admin: {}
  release:
    souls: [oats-maintainer]
    machines: { release-1: {} }
    permanent-agents:
      release-maintainer: { soul: oats-maintainer, owner: ${ownerDID} }
    automations:
      release: { soul: oats-maintainer, owner: ana, runs: release-1, schedule: "30 2 * * 1" }
    operations: [teams.rotate]
  product:
    souls: [oats-product-expert, oats.okf/knowledge-maintainer]
    machines: { build-1: {} }
    automations:
      proposal-review: { soul: oats.okf/knowledge-maintainer, owner: carla, runs: build-1, on: pull_request.opened }
      nightly: { soul: oats-product-expert, owner: carla, runs: build-1, schedule: "0 6 * * *" }
  design:
    repositories: [github.com/oats/design]
    souls: [aweb-designer, oats-product-expert]
`);
  assert.deepEqual(problems, []);
  assert.equal(valid, true);
  assert.equal(definition.everyAgentAnswersToAPerson, true);
  assert.deepEqual(definition.repositories, ["git:github.com/oats/oats", "git:github.com/oats/internal"]);
  assert.deepEqual(definition.packages, [{ id: "oats.okf", version: "git:github.com/oats/okf@0123456789abcdef0123456789abcdef01234567" }]);
  assert.deepEqual(definition.defaultCapabilities, ["knowledge", "tasks"]);
  const [admin, release, product, design] = definition.teams;
  assert.equal(admin.name, "admin");
  assert.deepEqual(release, {
    name: "release", teamId: "release:oats.example", repositories: [], souls: ["oats-maintainer"], machines: [{ id: "release-1" }],
    permanentAgents: [{ name: "release-maintainer", address: "oats.example/release-maintainer", soul: "oats-maintainer", owner: ownerDID }],
    automations: [{ id: "release", permanentAgent: null, soul: "oats-maintainer", owner: "ana", runs: "release-1", schedule: "30 2 * * 1", on: null }],
    operations: ["teams.rotate"],
  });
  assert.deepEqual(product.automations.map((a) => [a.soul, a.schedule, a.on]), [["oats.okf/knowledge-maintainer", null, "pull_request.opened"], ["oats-product-expert", "0 6 * * *", null]]);
  assert.deepEqual(design.repositories, ["git:github.com/oats/design"]);
});

test("a refused file has no definition, and each problem says where, what, and what to change", () => {
  assert.deepEqual(parse(`organization: acme.com\nteams:\n  admin: {}\n  product:\n    permanent-agents:\n      librarian: { soul: keeper, owner: ${ownerDID} }\n`), {
    valid: false,
    problems: [{ pointer: "/teams/product/permanent-agents/librarian/soul", line: 6, message: "permanent agent librarian runs keeper, which team product does not offer. Add it to product's souls, or choose one of them." }],
  });
});

const team = (body) => `organization: acme.com\nteams:\n  product: { ${body} }\n`;
const withRule = (rule, body) => `rules: { every-agent-answers-to-a-person: ${rule} }\n${team(body)}`;
const at = (text) => parse(text).problems.map((p) => p.pointer);

for (const [name, text, pointer] of [
  ["no organization", "teams: { admin: {} }\n", ""],
  ["an organization that is not a domain", "organization: Acme.com\nteams: { admin: {} }\n", "/organization"],
  ["no teams", "organization: acme.com\n", ""],
  ["an empty teams map", "organization: acme.com\nteams: {}\n", "/teams"],
  ["a team name the registry cannot hold", "organization: acme.com\nteams: { Product: {} }\n", "/teams/Product"],
  ["a team that is not a map", "organization: acme.com\nteams:\n  admin:\n", "/teams/admin"],
  ["people", team("people: [ana]"), "/teams/product/people"],
  ["a sandbox", team("machines: { m: { sandboxes: {} } }"), "/teams/product/machines/m/sandboxes"],
  ["a machine name with a space", team('machines: { "m 1": {} }'), "/teams/product/machines/m 1"],
  ["a repository reference with a revision", team('repositories: ["github.com/acme/x@main"]'), "/teams/product/repositories/0"],
  ["a package that is not pinned", `packages: { oats.okf: newest }\n${team("")}`, "/packages/oats.okf"],
  ["a package pinned to a catalog version (aweb-adyx.56)", `packages: { oats.okf: v6.0.0 }\n${team("")}`, "/packages/oats.okf"],
  ["a package pinned to a tag (aweb-adyx.56)", `packages: { oats.okf: "git:github.com/oats/okf@v6.0.0" }\n${team("")}`, "/packages/oats.okf"],
  ["a package pinned to a short commit (aweb-adyx.56)", `packages: { oats.okf: "git:github.com/oats/okf@0123456" }\n${team("")}`, "/packages/oats.okf"],
  ["a rule that is not true or false", withRule("maybe", ""), "/rules/every-agent-answers-to-a-person"],
  ["a rule left empty", withRule("", ""), "/rules/every-agent-answers-to-a-person"],
  ["an agent with no owner", team("souls: [s], permanent-agents: { a: { soul: s } }"), "/teams/product/permanent-agents/a"],
  ["an agent with an owner alias", team("souls: [s], permanent-agents: { a: { soul: s, owner: ana } }"), "/teams/product/permanent-agents/a/owner"],
  ["an agent with an owner DID of the wrong byte length", team("souls: [s], permanent-agents: { a: { soul: s, owner: did:aw:111111111111111111111 } }"), "/teams/product/permanent-agents/a/owner"],
  ["an agent with no soul", team(`permanent-agents: { a: { owner: ${ownerDID} } }`), "/teams/product/permanent-agents/a"],
  ["an automation with no owner", team("souls: [s], machines: { m: {} }, automations: { n: { soul: s, runs: m, on: pull_request.opened } }"), "/teams/product/automations/n"],
  ["an automation that runs nothing", team("machines: { m: {} }, automations: { n: { owner: ana, runs: m, on: pull_request.opened } }"), "/teams/product/automations/n"],
  ["an automation that runs both", team(`souls: [s], machines: { m: {} }, permanent-agents: { a: { soul: s, owner: ${ownerDID} } }, automations: { n: { soul: s, permanent-agent: a, owner: ana, runs: m, on: pull_request.opened } }`), "/teams/product/automations/n"],
  ["an automation of a soul not offered", team("machines: { m: {} }, automations: { n: { soul: s, owner: ana, runs: m, on: pull_request.opened } }"), "/teams/product/automations/n/soul"],
  ["an automation of another team's agent", team("machines: { m: {} }, automations: { n: { permanent-agent: a, runs: m } }"), "/teams/product/automations/n/permanent-agent"],
  ["an automation on another team's machine", team("souls: [s], automations: { n: { soul: s, owner: ana, runs: m, on: pull_request.opened } }"), "/teams/product/automations/n/runs"],
  ["an automation that is always on, which does not run yet", team("souls: [s], machines: { m: {} }, automations: { n: { soul: s, owner: ana, runs: m } }"), "/teams/product/automations/n"],
  ["an automation with both a schedule and a trigger", team('souls: [s], machines: { m: {} }, automations: { n: { soul: s, owner: ana, runs: m, schedule: "0 6 * * *", on: pull_request.opened } }'), "/teams/product/automations/n"],
  ["an automation on a schedule the scheduler cannot run", team('souls: [s], machines: { m: {} }, automations: { n: { soul: s, owner: ana, runs: m, schedule: "not-a-cron" } }'), "/teams/product/automations/n/schedule"],
  ["an automation on a schedule with a field out of range", team('souls: [s], machines: { m: {} }, automations: { n: { soul: s, owner: ana, runs: m, schedule: "0 25 * * *" } }'), "/teams/product/automations/n/schedule"],
  ["an automation on an event aweb does not watch", team("souls: [s], machines: { m: {} }, automations: { n: { soul: s, owner: ana, runs: m, on: push } }"), "/teams/product/automations/n/on"],
  ["a name no operation has", "organization: acme.com\nteams:\n  admin: { operations: [teams.rotate, nonsense] }\n", "/teams/admin/operations/1"],
  ["an operation in two teams", "organization: acme.com\nteams:\n  admin: { operations: [teams.rotate] }\n  b: { operations: [teams.create, teams.rotate] }\n", "/teams/b/operations/1"],
]) test(`${name} is refused at its place`, () => assert.deepEqual(at(text), [pointer]));

test("owners are not needed when agents need not answer to a person", () => {
  assert.deepEqual(at(withRule("false", "souls: [s], machines: { m: {} }, automations: { n: { soul: s, runs: m, schedule: \"0 6 * * *\" } }")), []);
  // A permanent agent needs its owner under either rule: nobody else can start it.
  assert.deepEqual(at(withRule("false", "souls: [s], permanent-agents: { a: { soul: s } }")), ["/teams/product/permanent-agents/a"]);
});

const AGENT = `souls: [s], machines: { m: {}, n: {} }, permanent-agents: { a: { soul: s, owner: ${ownerDID} } }`;

test("an automation names a permanent agent, which answers to its own owner", () => {
  const read = parse(team(`${AGENT}, automations: { nightly: { permanent-agent: a, runs: m, schedule: "0 6 * * *" }, review: { permanent-agent: a, runs: m, on: pull_request.opened } }`));
  assert.deepEqual(read.problems ?? [], []);
  const [{ automations }] = read.definition.teams.filter((t) => t.name === "product");
  assert.deepEqual(automations.map(({ id, permanentAgent, soul, owner }) => ({ id, permanentAgent, soul, owner })), [
    { id: "nightly", permanentAgent: "a", soul: "s", owner: ownerDID },
    { id: "review", permanentAgent: "a", soul: "s", owner: ownerDID },
  ]);
});

test("what cannot be meant, or does not run yet, is refused with one plain sentence", () => {
  const said = (body) => parse(team(body)).problems.map((p) => p.message);
  const agent = (automations) => said(`${AGENT}, automations: { ${automations} }`);
  // One agent has one home, on one machine.
  assert.deepEqual(agent('x: { permanent-agent: a, runs: m, schedule: "0 6 * * *" }, y: { permanent-agent: a, runs: n, schedule: "0 7 * * *" }'),
    ["automation y runs permanent agent a on n, and automation x runs it on m. A permanent agent lives on one machine: name the same one in both."]);
  assert.deepEqual(agent('x: { permanent-agent: a, owner: ana, runs: m, schedule: "0 6 * * *" }'),
    ["automation x names an owner, and permanent agent a has its own. Remove owner: here."]);
  // With neither schedule: nor on: it is always on, which only a permanent agent can be.
  assert.deepEqual(agent("x: { permanent-agent: a, runs: m }"), []);
  assert.deepEqual(agent("x: { soul: s, owner: ana, runs: m }"),
    ["automation x has no schedule: and no on:, so it would always be on, and only a permanent agent can be. Name one with permanent-agent: in place of soul:, or add schedule: or on:."]);
});

test("a file that is not YAML is one problem", () => {
  for (const bytes of [Buffer.from("a:\n  b: 1\n c: 2\n"), Buffer.from("organization: a.com\norganization: b.com\n"), Buffer.from([0x61, 0xff]), Buffer.from("[]\n")]) {
    const { valid, problems } = parseOrgDefinition(bytes);
    assert.equal(valid, false);
    assert.equal(problems.length, 1);
    assert.ok(problems[0].message);
  }
});

test("a repository's address holds no password or token, and the refusal does not repeat it", () => {
  const read = (ref) => parseOrgDefinition(Buffer.from(`organization: acme.com\nrepositories: ["${ref}"]\nteams:\n  product: { repositories: ["${ref}"] }\n`));
  for (const ref of ["ssh://git:SECRET@github.com/acme/souls.git", "ssh://git%3ASECRET@github.com/acme/souls.git", "SSH://git:SECRET@github.com/acme/souls.git", "https://SECRET@github.com/acme/souls.git", "https://git:SECRET@github.com/acme/souls.git", "git:SECRET@github.com:acme/souls.git"].flatMap((ref) => [ref, ` ${ref}`, `\\t${ref} `])) {
    const { valid, problems } = read(ref);
    assert.equal(valid, false, ref);
    assert.deepEqual(problems.map((p) => p.pointer).sort(), ["/repositories/0", "/teams/product/repositories/0"], ref);
    for (const { message } of problems) assert.match(message, /^This address holds a password or a token\./, ref);
    assert.doesNotMatch(JSON.stringify(problems), /SECRET/, ref);
  }
  // Neither is one that is no address at all repeated: what is wrong with it may be the secret.
  const broken = read("ssh://git:SEC/RET@github.com/acme/souls.git");
  assert.deepEqual(broken.problems.map((p) => p.message), Array(2).fill("This is not a repository, like github.com/acme/souls, with no revision."));
  const map = parseOrgDefinition(Buffer.from("organization: acme.com\nrepositories: [5, { \"ssh://git:SECRET@github.com/acme/souls.git\": x }, \"\"]\nteams:\n  admin: {}\n"));
  assert.deepEqual(map.problems.map((p) => [p.pointer, p.message]), [0, 1, 2].map((i) => [`/repositories/${i}`, "This is not a repository, like github.com/acme/souls, with no revision."]));
  assert.deepEqual(read(" github.com/acme/souls ").definition?.repositories, ["git:github.com/acme/souls"]);
  for (const ref of ["ssh://git@github.com:2222/acme/souls.git", "ssh://github.com/acme/souls.git", "git@github.com:acme/souls.git"]) assert.deepEqual(read(ref).definition?.repositories, [ref], ref);
});

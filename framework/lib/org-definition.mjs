/**
 * The one reader of an organisation's aweb-org.yaml: its bytes in, what they say out. `aweb spawn` imports it, and
 * `aweb org` runs it through the bound framework, so both read each field alike. It reads no disk, network or
 * registry, and `valid: true` says only that the file is well formed. Nothing in the file makes anyone a member.
 */
import { parseConfigData, isJsonSource } from "./config-data.mjs";
import { decodeUtf8, lineAt } from "./canonical-json.mjs";
import { PACKAGE_ID_RE } from "./package-catalog.mjs";
import { classifyPackageValue } from "./packages.mjs";
import { parseRepoRef } from "./remote.mjs";

/** The result's version. */
export const ORG_DEFINITION_API = 1;
/** The most problems one answer lists. */
export const PROBLEM_LIMIT = 64;
const TEAM_LIMIT = 256;
const ITEM_LIMIT = 1024;
const MESSAGE_BYTES = 1024;

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** A team's name, and a permanent agent's: the team-name rule of docs/awid-sot.md. */
const NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?$/;
const MACHINE_RE = /^[a-z0-9][a-z0-9_-]{0,127}$/;
const OPERATION_RE = /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$/;
const CAPABILITY_RE = /^[a-z0-9][a-z0-9._-]*$/;
const SOUL_RE = /^(?:[a-z0-9][a-z0-9._-]*\/)?[a-z0-9]+(?:-[a-z0-9]+)*$/;
const REPO_RE = /^(?:git@[^@\s]+|ssh:\/\/[A-Za-z0-9._~][A-Za-z0-9._~-]*@[^@\s]+|[^@\s]+)$/;
const PHASE_2 = new Set(["sandboxes", "sandboxed", "credentials", "egress"]);
const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const isMap = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const under = (pointer, key) => `${pointer}/${String(key).replace(/~/g, "~0").replace(/\//g, "~1")}`;
const isDomain = (text) => text.length <= 253 && text.split(".").every((label) => LABEL_RE.test(label));
const isVersion = (text) => classifyPackageValue(text).problem === undefined;

function isRepo(text) {
  if (!REPO_RE.test(text) || text.startsWith("/")) return false;
  try { parseRepoRef(text); return true; }
  catch (error) { if (error.code === "E_REPO_REF") return false; throw error; }
}

/** Whether `text` is a did:aw: the base58 of a 20-byte digest. */
function isDidAw(text) {
  const digits = /^did:aw:([1-9A-HJ-NP-Za-km-z]{20,28})$/.exec(text)?.[1];
  if (!digits) return false;
  let number = 0n;
  for (const digit of digits) number = number * 58n + BigInt(BASE58.indexOf(digit));
  const zeros = /^1*/.exec(digits)[0].length;
  return zeros + (number === 0n ? 0 : Math.ceil(number.toString(16).length / 2)) === 20;
}

function boundedMessage(text) {
  let out = "";
  for (const point of text) {
    if (Buffer.byteLength(out + point, "utf8") > MESSAGE_BYTES) break;
    out += point;
  }
  return out;
}

const problem = (code, reason, pointer, line, message) => ({ code, reason, pointer, line, message: boundedMessage(message) });

function refusal(problems) {
  const listed = problems.length <= PROBLEM_LIMIT ? problems : [...problems.slice(0, PROBLEM_LIMIT - 1),
    problem("E_ORG_LIMIT", "problems-truncated", null, null, `${problems.length - PROBLEM_LIMIT + 1} more problems are not listed`)];
  return { orgDefinitionApi: ORG_DEFINITION_API, valid: false, problems: listed };
}

/**
 * What `bytes`, the content of an aweb-org.yaml, says: `{orgDefinitionApi, valid: true, definition, problems: []}`,
 * every field present and every list in the file's order, or `{orgDefinitionApi, valid: false, problems}`. A problem
 * is `{code, reason, pointer, line, message}`; its pointer and line are null when the file could not be decoded.
 */
export function parseOrgDefinition(bytes) {
  let source, data;
  try {
    source = decodeUtf8(bytes);
    if (isJsonSource(source)) return refusal([problem("E_ORG_DECODE", "yaml-required", null, null, "aweb-org.yaml must be YAML, not JSON")]);
    data = parseConfigData(bytes, { format: "yaml", keyOrder: true });
  } catch (error) {
    if (error.code === "resource-limit") return refusal([problem("E_ORG_LIMIT", null, null, null, error.message)]);
    if (error.code === "invalid-declaration") return refusal([problem("E_ORG_DECODE", null, null, null, error.message)]);
    throw error;
  }
  const problems = [];
  const definition = readDefinition(data, (reason, pointer, message, code = "E_ORG_SCHEMA") => {
    const span = data.origins[pointer]?.span;
    problems.push(problem(code, reason, pointer, span ? lineAt(source, span.start) : null, message));
  });
  if (problems.length) return refusal(problems);
  return { orgDefinitionApi: ORG_DEFINITION_API, valid: true, definition, problems };
}

function readDefinition({ value: root, keyOrder }, refuse) {
  /** The map at `pointer`, or null once refused. */
  const map = (value, pointer, keys) => {
    if (!isMap(value)) { refuse("type", pointer, `${pointer || "the file"} must be a map; write {} for an empty one`); return null; }
    for (const key of keys ? keyOrder[pointer] : []) {
      if (PHASE_2.has(key)) refuse("phase-2-unsupported", under(pointer, key), `${key} is not supported yet`);
      else if (!keys.includes(key)) refuse("unknown-key", under(pointer, key), `${key} is not a field here; the fields are ${keys.join(", ") || "none"}`);
    }
    return value;
  };
  /** The entries of the map at `pointer` in the file's order, each `[key, value, pointer]`; none when absent. */
  const entries = (value, pointer, isKey, what, limit = ITEM_LIMIT) => {
    if (value === undefined || !map(value, pointer)) return [];
    const keys = keyOrder[pointer];
    if (keys.length > limit) { refuse(null, pointer, `at most ${limit} entries`, "E_ORG_LIMIT"); return []; }
    return keys.filter((key) => {
      if (!isKey(key)) refuse("pattern", under(pointer, key), `${JSON.stringify(key)} is not ${what}`);
      return isKey(key);
    }).map((key) => [key, value[key], under(pointer, key)]);
  };
  const text = (value, pointer, isValid, what) => {
    if (typeof value !== "string") refuse("type", pointer, `must be ${what}`);
    else if (!isValid(value)) refuse("pattern", pointer, `${JSON.stringify(value)} is not ${what}`);
    else return value;
    return null;
  };
  /** The distinct strings of the list at `pointer`; none when absent. */
  const list = (value, pointer, isValid, what) => {
    if (value === undefined) return [];
    if (!Array.isArray(value)) { refuse("type", pointer, "must be a list"); return []; }
    if (value.length > ITEM_LIMIT) { refuse(null, pointer, `at most ${ITEM_LIMIT} items`, "E_ORG_LIMIT"); return []; }
    const seen = new Set();
    value.forEach((item, i) => {
      if (text(item, under(pointer, i), isValid, what) === null) return;
      if (seen.has(item)) refuse("duplicate", under(pointer, i), `${JSON.stringify(item)} is listed twice`);
      seen.add(item);
    });
    return [...seen];
  };
  const required = (value, pointer, key) => {
    if (value === undefined) refuse("required", pointer, `${key} is required`);
    return value !== undefined;
  };

  if (!map(root, "", ["schemaVersion", "organization", "rules", "repositories", "packages", "defaults", "teams"])) return null;
  if (root.schemaVersion !== undefined && root.schemaVersion !== 1) refuse("version-unsupported", "/schemaVersion", "this reader reads schemaVersion 1");
  const organization = required(root.organization, "", "organization")
    ? text(root.organization, "/organization", isDomain, "a lowercase DNS domain") : null;

  let everyAgentAnswersToAPerson = true;
  if (root.rules !== undefined && map(root.rules, "/rules", ["every-agent-answers-to-a-person"])) {
    const rule = root.rules["every-agent-answers-to-a-person"];
    if (rule !== undefined && typeof rule !== "boolean") refuse("type", "/rules/every-agent-answers-to-a-person", "must be true or false");
    else if (rule !== undefined) everyAgentAnswersToAPerson = rule;
  }
  const repo = [isRepo, "a repository reference without a revision, like git:github.com/acme/souls"];
  const soul = [(name) => SOUL_RE.test(name), "a soul's name, <soul> or <package>/<soul>"];
  const repositories = list(root.repositories, "/repositories", ...repo);
  const packages = [];
  for (const [id, version, at] of entries(root.packages, "/packages", (key) => PACKAGE_ID_RE.test(key), "a package id")) {
    packages.push({ id, version: text(version, at, isVersion, "a version like v2.1.3, or git:<repo>@<ref>") });
  }
  let defaultCapabilities = [];
  if (root.defaults !== undefined && map(root.defaults, "/defaults", ["capabilities"])) {
    defaultCapabilities = list(root.defaults.capabilities, "/defaults/capabilities", (name) => CAPABILITY_RE.test(name), "a capability's name");
  }

  const agentTeam = new Map(), operationTeam = new Map(), teams = [];
  if (required(root.teams, "", "teams") && isMap(root.teams) && keyOrder["/teams"].length === 0) refuse("required", "/teams", "at least one team is required");
  for (const [name, value, at] of entries(root.teams, "/teams", (key) => NAME_RE.test(key), "a team's name", TEAM_LIMIT)) {
    if (!map(value, at, ["repositories", "souls", "machines", "permanent-agents", "automations", "operations"])) continue;
    const team = { name, teamId: `${name}:${organization}`, repositories: list(value.repositories, `${at}/repositories`, ...repo),
      souls: list(value.souls, `${at}/souls`, ...soul), machines: [], permanentAgents: [], automations: [], operations: [] };
    for (const [id, machine, where] of entries(value.machines, `${at}/machines`, (key) => MACHINE_RE.test(key), "a machine's id")) {
      if (map(machine, where, [])) team.machines.push({ id });
    }
    for (const [agent, declared, where] of entries(value["permanent-agents"], `${at}/permanent-agents`, (key) => NAME_RE.test(key), "a permanent agent's name")) {
      if (agentTeam.has(agent)) refuse("permanent-agent-duplicate", where, `${agent} is already declared by team ${agentTeam.get(agent)}`);
      agentTeam.set(agent, name);
      if (!map(declared, where, ["soul", "owner"])) continue;
      const offered = required(declared.soul, where, "soul") ? text(declared.soul, `${where}/soul`, ...soul) : null;
      if (offered !== null && !team.souls.includes(offered)) refuse("reference", `${where}/soul`, `team ${name} does not offer the soul ${offered}; list it in the team's souls`);
      let owner = null;
      if (declared.owner !== undefined) owner = text(declared.owner, `${where}/owner`, isDidAw, "a person's did:aw");
      else if (everyAgentAnswersToAPerson) refuse("owner-required", where, `${agent} needs an owner, because every agent answers to a person`);
      team.permanentAgents.push({ name: agent, address: `${organization}/${agent}`, soul: offered, owner });
    }
    for (const [id, , where] of entries(value.automations, `${at}/automations`, () => true, "")) {
      refuse("automations-unsupported", where, `the automation ${id} cannot be declared here yet`);
    }
    team.operations = list(value.operations, `${at}/operations`, (text) => OPERATION_RE.test(text), "an operation's name, like teams.rotate");
    team.operations.forEach((operation, i) => {
      if (operationTeam.has(operation)) refuse("operation_duplicate", `${at}/operations/${i}`, `${operation} is already given to team ${operationTeam.get(operation)}`);
      operationTeam.set(operation, name);
    });
    teams.push(team);
  }
  return { schemaVersion: 1, organization, everyAgentAnswersToAPerson, repositories, packages, defaultCapabilities, teams };
}

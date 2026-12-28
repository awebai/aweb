/**
 * The one reader of an organisation's aweb-org.yaml: its bytes in, what they say out. `aweb spawn` imports it, and
 * `aweb org` runs it through the bound framework, so both read each field alike. It reads no disk, network or
 * registry. Nothing in the file makes anyone a member.
 */
import { parseConfigData } from "./config-data.mjs";
import { decodeUtf8, lineAt } from "./canonical-json.mjs";
import { classifyPackageValue } from "./packages.mjs";

const PACKAGE_COMMIT_RE = /^[0-9a-f]{40}$/;
import { parseRepoRef } from "./remote.mjs";
import { validateCron } from "./schedule-cron.mjs";

// The names the registry can hold (docs/awid-sot.md).
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?$/;
const MACHINE_RE = /^[a-z0-9][a-z0-9_-]{0,127}$/;
// The pull request events the trigger poller infers (lib/triggers.mjs).
const ON_RE = /^pull_request\.(?:opened|reopened|ready_for_review|labeled|synchronize)$/;
const OPERATION_RE = /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$/;
const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function isRegisteredDID(text) {
  const suffix = text.slice("did:aw:".length);
  if (!text.startsWith("did:aw:") || suffix.length < 20 || suffix.length > 28 || /[^1-9A-HJ-NP-Za-km-z]/.test(suffix)) return false;
  let value = 0n;
  for (const char of suffix) value = value * 58n + BigInt(BASE58.indexOf(char));
  const leadingZeros = suffix.match(/^1*/)[0].length;
  const significantBytes = value === 0n ? 0 : Math.ceil(value.toString(16).length / 2);
  return leadingZeros + significantBytes === 20;
}

// A word of a reader's command (docs/session-reader.md, docs/task-reader.md of the aweb repository), which runs with
// no shell: no space, quote or character that a shell would read, so that none looks as if it did something.
const WORD_RE = /^[A-Za-z0-9@%+=:,._/-]{1,200}$/;
const READER_WORDS_MAX = 8;

/** Whether the address `text` holds more than a plain ssh user name before its host: a password or a token, also an
 *  encoded one. Anybody who can read the file would have it, and so would whatever is handed the address. */
function holdsSecret(text) {
  const [, scheme, user] = /^(?:([a-z][a-z0-9+.-]*):\/\/)?([^/]*)@/i.exec(text) ?? [];
  return user !== undefined && !((scheme ?? "ssh").toLowerCase() === "ssh" && /^[A-Za-z0-9._-]+$/.test(user));
}

const isMap = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const isDomain = (text) => text.length <= 253 && text.split(".").every((label) => LABEL_RE.test(label));
const lastName = (soul) => soul.slice(soul.lastIndexOf("/") + 1);
const under = (pointer, key) => `${pointer}/${String(key).replace(/~/g, "~0").replace(/\//g, "~1")}`;

/** `text` as the repository reference the framework reads, or null. A bare host/path is one the framework spells git:host/path. */
function repositoryRef(text) {
  if (/@[^@:/]+$/.test(text)) return null;
  for (const ref of [text, `git:${text}`]) {
    try { parseRepoRef(ref); return ref; } catch (error) { if (error.code !== "E_REPO_REF") throw error; }
  }
  return null;
}

/**
 * What `bytes`, the content of an aweb-org.yaml, says: `{valid: true, definition, problems: []}` with every field
 * present, or `{valid: false, problems}`. A problem is `{pointer, line, message}`: where in the file, and what is
 * wrong with what to change. Its line is null when the file could not be decoded.
 * `written` is the reading of a file that somebody is about to apply (`aweb org check`, `plan`, `apply`). Any other
 * reads one that may have been applied with an earlier version, and does not refuse the whole organisation for what
 * that version took: a permanent agent with no owner is then read with `owner: null`, and it alone does not run.
 */
export function parseOrgDefinition(bytes, { written = false } = {}) {
  let source, data;
  try {
    source = decodeUtf8(bytes);
    data = parseConfigData(bytes, { format: "yaml" });
  } catch (error) {
    if (error.code !== "resource-limit" && error.code !== "invalid-declaration") throw error;
    return { valid: false, problems: [{ pointer: "", line: null, message: error.message }] };
  }
  const problems = [];
  const definition = readDefinition(data.value, (pointer, message) => {
    const span = data.origins[pointer]?.span;
    problems.push({ pointer, line: span ? lineAt(source, span.start) : null, message });
  }, written);
  return problems.length ? { valid: false, problems } : { valid: true, definition, problems };
}

function readDefinition(root, refuse, written) {
  /** Whether `value` is a map holding only `fields` (any key when absent). */
  const map = (value, pointer, fields) => {
    if (!isMap(value)) { refuse(pointer, `${pointer || "the file"} must be a map. Write {} for an empty one.`); return false; }
    for (const key of fields ? Object.keys(value) : []) {
      if (!fields.includes(key)) refuse(under(pointer, key), `${key} is not a field here. ${fields.length ? `The fields are ${fields.join(", ")}.` : "Remove it."}`);
    }
    return true;
  };
  /** The entries of the map at `pointer`, each `[key, value, pointer]`; none when absent. */
  const entries = (value, pointer, isKey = () => true, what = "") => {
    if (value === undefined || !map(value, pointer)) return [];
    return Object.entries(value).filter(([key]) => {
      if (!isKey(key)) refuse(under(pointer, key), `${JSON.stringify(key)} is not ${what}.`);
      return isKey(key);
    }).map(([key, item]) => [key, item, under(pointer, key)]);
  };
  /** The text at `pointer`, or null: absent, or refused. */
  const text = (value, pointer, what, isValid = (found) => found !== "") => {
    if (value === undefined) return null;
    if (typeof value === "string" && isValid(value)) return value;
    refuse(pointer, `${JSON.stringify(value)} is not ${what}.`);
    return null;
  };
  /** The texts of the list at `pointer`; none when absent. */
  const list = (value, pointer, what, isValid) => {
    if (value === undefined) return [];
    if (!Array.isArray(value)) { refuse(pointer, `${pointer} must be a list.`); return []; }
    return value.map((item, i) => text(item, under(pointer, i), what, isValid));
  };
  // Read trimmed, as parseRepoRef reads it. What is refused is named by its place and never repeated: it may hold a secret.
  const repositories = (value, pointer) => {
    if (value !== undefined && !Array.isArray(value)) refuse(pointer, `${pointer} must be a list.`);
    return (Array.isArray(value) ? value : []).map((found, i) => {
      const ref = typeof found === "string" ? found.trim() : "", secret = holdsSecret(ref);
      const read = secret ? null : repositoryRef(ref);
      if (read === null) refuse(under(pointer, i), secret
        ? "This address holds a password or a token. Write it without, and give Git the access: an SSH key, or a credential helper."
        : "This is not a repository, like github.com/acme/souls, with no revision.");
      return read;
    });
  };

  if (!map(root, "", ["organization", "repositories", "packages", "defaults", "memory", "tasks", "rules", "teams"])) return null;
  if (root.organization === undefined) refuse("", "The file does not name the organization. Add organization: with its domain.");
  const organization = text(root.organization, "/organization", "a domain in lower case, like acme.com", isDomain);

  // Whether the organization's computers tell its teams' services which agents run (docs/agent-state.md of
  // aweb), and which automations and how each run went (docs/automation-runs.md). A file that says nothing says
  // no to each: a yes covers what its line named when it was given. report-automations counts only beside
  // report-agents: true, so that whoever wants quiet needs to change that line alone.
  let everyAgentAnswersToAPerson = true, reportAgents = false, reportAutomations = false, threadsCloseByThemselves = false;
  if (root.rules !== undefined && map(root.rules, "/rules", ["every-agent-answers-to-a-person", "report-agents", "report-automations", "threads-close-by-themselves"])) {
    const rule = (name, absent) => {
      const found = root.rules[name] === undefined ? absent : root.rules[name];
      if (typeof found !== "boolean") refuse(`/rules/${name}`, `${name} must be true or false.`);
      return found;
    };
    everyAgentAnswersToAPerson = rule("every-agent-answers-to-a-person", true);
    reportAgents = rule("report-agents", false);
    reportAutomations = rule("report-automations", false);
    // Off without the key: the client and the stream bridge read it (docs/mail-and-chat.md of the aweb repository,
    // "Threads that close by themselves"). It is local: `aweb org apply` sends it nowhere.
    threadsCloseByThemselves = rule("threads-close-by-themselves", false);
  }
  // A tag or a catalog version can move, and the lock that records the commit is each machine's own, so a
  // fresh machine would run whatever it points at then. The file is signed by its commit; its packages are
  // pinned only when they name a commit too (aweb-adyx.56).
  const packages = entries(root.packages, "/packages").map(([id, version, where]) => {
    const value = classifyPackageValue(version);
    if (value.problem) refuse(where, `package ${id} ${value.problem}.`);
    else if (value.kind !== "git" || !PACKAGE_COMMIT_RE.test(value.at)) refuse(where, `package ${id} must be pinned to a full commit: write git:<repository>@<40-hex commit>. A tag or a catalog version can move, and a machine that syncs later would run what it points at then.`);
    return { id, version };
  });
  const defaultCapabilities = root.defaults !== undefined && map(root.defaults, "/defaults", ["capabilities"])
    ? list(root.defaults.capabilities, "/defaults/capabilities", "a capability's name") : [];

  /** The words of the command that `key: { reader: [...] }` names, or null: no such key. `reads` says what it reads. */
  const readerOf = (key, reads) => {
    const at = `/${key}`, found = root[key];
    if (found === undefined || !map(found, at, ["reader"])) return null;
    if (found.reader === undefined) { refuse(at, `${key} names no reader. Add reader:, with the words of the command that reads ${reads}, or remove ${key}:.`); return null; }
    const words = list(found.reader, `${at}/reader`, "a plain word of a command: letters, digits and @ % + = : , . _ / -", (word) => WORD_RE.test(word));
    if (Array.isArray(found.reader) && (words.length < 1 || words.length > READER_WORDS_MAX)) refuse(`${at}/reader`, `reader must have 1 to ${READER_WORDS_MAX} words: the command, then its arguments.`);
    const [command] = words;
    if (command && (command.startsWith("-") || (command.includes("/") && !command.startsWith("/")))) refuse(`${at}/reader/0`, `${JSON.stringify(command)} is not a command: write its name, which is looked up on PATH, or its absolute path.`);
    return words;
  };
  // The organisation's session reader (aweb.memory, docs/session-reader.md) and its Task reader (docs/task-reader.md
  // of the aweb repository).
  const sessionReader = readerOf("memory", "your sessions"), taskReader = readerOf("tasks", "your Tasks");

  if (root.teams === undefined) refuse("", "The file names no team. Add teams:, with admin: {} under it.");
  else if (isMap(root.teams) && Object.keys(root.teams).length === 0) refuse("/teams", "teams names no team. Add admin: {} under it.");
  const operationTeam = new Map(), teams = [];
  for (const [name, value, at] of entries(root.teams, "/teams", (key) => NAME_RE.test(key), "a team's name: lowercase letters, digits and dashes")) {
    if (!map(value, at, ["repositories", "souls", "machines", "permanent-agents", "automations", "operations", "warm-coordinator"])) continue;
    const souls = list(value.souls, `${at}/souls`, "a soul's name");
    const machines = entries(value.machines, `${at}/machines`, (key) => MACHINE_RE.test(key), "a machine's name: lowercase letters, digits, dashes and underscores")
      .map(([id, machine, where]) => { map(machine, where, []); return { id }; });

    /** The soul at `pointer`, which `who` runs and the team must offer. */
    const offered = (found, pointer, who) => {
      const soul = text(found, pointer, "a soul's name");
      if (soul !== null && !souls.includes(soul)) refuse(pointer, `${who} runs ${soul}, which team ${name} does not offer. Add it to ${name}'s souls, or choose one of them.`);
      return soul;
    };
    const ownerOf = (found, pointer, who, permanent = false) => {
      if (found === undefined && permanent && written) refuse(pointer, `${who} has no owner, and only its owner can start it. Add owner:, with that person's did:aw.`);
      else if (found === undefined && everyAgentAnswersToAPerson === true) refuse(pointer, `${who} has no owner, and every agent answers to a person. Add owner:.`);
      return permanent
        ? text(found, `${pointer}/owner`, "a person's registered did:aw", isRegisteredDID)
        : text(found, `${pointer}/owner`, "a person");
    };

    const permanentAgents = [];
    for (const [agent, declared, where] of entries(value["permanent-agents"], `${at}/permanent-agents`, (key) => NAME_RE.test(key), "an agent's name: lowercase letters, digits and dashes")) {
      if (!map(declared, where, ["soul", "owner"])) continue;
      const who = `permanent agent ${agent}`;
      if (declared.soul === undefined) refuse(where, `${who} has no soul. Add soul:, with one that team ${name} offers.`);
      permanentAgents.push({ name: agent, address: `${organization}/${agent}`, soul: offered(declared.soul, `${where}/soul`, who), owner: ownerOf(declared.owner, where, who, true) });
    }

    const automations = [];
    for (const [id, declared, where] of entries(value.automations, `${at}/automations`)) {
      if (!map(declared, where, ["permanent-agent", "soul", "owner", "runs", "schedule", "on"])) continue;
      const who = `automation ${id}`, agent = declared["permanent-agent"];
      if ((agent === undefined) === (declared.soul === undefined)) refuse(where, `${who} must name what it runs: either permanent-agent: or soul:.`);
      const permanentAgent = text(agent, `${where}/permanent-agent`, "a permanent agent's name");
      if (permanentAgent !== null && !permanentAgents.some((row) => row.name === permanentAgent)) refuse(`${where}/permanent-agent`, `${who} runs ${permanentAgent}, which is not a permanent agent of team ${name}. Add it there, or name one of them.`);
      const permanent = permanentAgents.find((row) => row.name === permanentAgent) ?? null;
      const soul = permanent ? permanent.soul : offered(declared.soul, `${where}/soul`, who);
      // An automation of a permanent agent answers to that agent's owner.
      if (permanent && declared.soul === undefined && declared.owner !== undefined) refuse(`${where}/owner`, `${who} names an owner, and permanent agent ${permanentAgent} has its own. Remove owner: here.`);
      const owner = permanent ? permanent.owner : soul !== null ? ownerOf(declared.owner, where, who) : text(declared.owner, `${where}/owner`, "a person");
      if (declared.runs === undefined) refuse(where, `${who} does not say where it runs. Add runs:, with a machine of team ${name}.`);
      const runs = text(declared.runs, `${where}/runs`, "a machine's name");
      if (runs !== null && !machines.some((row) => row.id === runs)) refuse(`${where}/runs`, `${who} runs on ${runs}, which is not a machine of team ${name}. Add it to ${name}'s machines, or name one of them.`);
      const schedule = text(declared.schedule, `${where}/schedule`, "a schedule"), on = text(declared.on, `${where}/on`, "an event");
      // An agent has one home, so one machine, whichever automations run it.
      const elsewhere = permanent && runs !== null ? automations.find((row) => row.permanentAgent === permanentAgent && row.runs !== null && row.runs !== runs) : undefined;
      if (elsewhere) refuse(`${where}/runs`, `${who} runs permanent agent ${permanentAgent} on ${runs}, and automation ${elsewhere.id} runs it on ${elsewhere.runs}. A permanent agent lives on one machine: name the same one in both.`);
      // With neither it is always on, which is one agent in one home: a permanent agent's.
      if (agent === undefined && declared.schedule === undefined && declared.on === undefined) refuse(where, `${who} has no schedule: and no on:, so it would always be on, and only a permanent agent can be. Name one with permanent-agent: in place of soul:, or add schedule: or on:.`);
      // The scheduler's own check: the zone is the running machine's, so only the cron is checked here.
      if (schedule !== null) { try { validateCron(schedule, "UTC", "schedule"); } catch (e) { refuse(`${where}/schedule`, `${who} has schedule ${JSON.stringify(schedule)}, which the scheduler cannot run (${e.message.replace(/^schedule: /, "")}). Use five cron fields: minute hour day month weekday.`); } }
      if (on !== null && !ON_RE.test(on)) refuse(`${where}/on`, `${who} starts on ${on}, which aweb does not watch. Use pull_request.opened, pull_request.reopened, pull_request.ready_for_review, pull_request.labeled or pull_request.synchronize.`);
      if (declared.schedule !== undefined && declared.on !== undefined) refuse(where, `${who} has both schedule: and on:. Keep one: a schedule, or a trigger.`);
      automations.push({ id, permanentAgent, soul, owner, runs, schedule, on });
    }

    const operations = list(value.operations, `${at}/operations`, "an operation's name, like teams.rotate", (found) => OPERATION_RE.test(found));
    operations.forEach((operation, i) => {
      if (operation !== null && operationTeam.has(operation)) refuse(`${at}/operations/${i}`, `operation ${operation} is already listed by team ${operationTeam.get(operation)}. List it in one team only.`);
      operationTeam.set(operation, name);
    });
    // The souls that `aweb coordinators` keeps one agent of warm for the team, one soul or a list of them; without
    // the key, none. `warmCoordinator` is the first, whose agent answers for a soul that is not named. It is local:
    // `aweb org apply` sends it nowhere. Whether a soul holds top-level threads is read with the souls
    // (lib/org-souls.mjs), not here.
    const warm = value["warm-coordinator"], warmAt = `${at}/warm-coordinator`, warmCoordinators = [];
    if (Array.isArray(warm) && warm.length === 0) refuse(warmAt, "warm-coordinator names no soul. Name one, or remove it.");
    for (const [found, where] of Array.isArray(warm) ? warm.map((item, i) => [item, under(warmAt, i)]) : [[warm, warmAt]]) {
      const soul = offered(found, where, "warm-coordinator");
      if (soul === null) continue;
      // An agent's name, and what it says in the coordinators' channel, hold the soul's last name only.
      const last = lastName(soul), other = warmCoordinators.find((named) => lastName(named) === last);
      if (other === soul) refuse(where, `warm-coordinator names ${soul} two times. Name each soul once.`);
      else if (other !== undefined) refuse(where, `warm-coordinator names ${other} and ${soul}, and the coordinators' channel knows both as ${last}. Name one of them.`);
      warmCoordinators.push(soul);
    }
    teams.push({ name, teamId: `${name}:${organization}`, repositories: repositories(value.repositories, `${at}/repositories`), souls, machines, permanentAgents, automations, operations, warmCoordinator: warmCoordinators[0] ?? null, warmCoordinators });
  }
  return { organization, everyAgentAnswersToAPerson, reportAgents, reportAutomations, threadsCloseByThemselves, repositories: repositories(root.repositories, "/repositories"), packages, defaultCapabilities, sessionReader, taskReader, teams };
}

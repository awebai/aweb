/**
 * lib/organisation.mjs — an organisation's aweb-org.yaml, as the workspace value the kernel discovers and
 * resolves from (lib/workspace.mjs loadLocal and observeWorkspace are its callers). The file is read from
 * disk; everything it lists is read as any workspace's members and packages are.
 */
import { oatsError } from "./errors.mjs";
import { parseOrgDefinition } from "./org-definition.mjs";
import { memberNameOf } from "./teams.mjs";

/** The team of the people who administer the organisation. No agent is a member of it. */
export const ADMIN = "admin";
/** The code of the warning that a default capability is left out of an agent that has no repository to keep it in. */
export const DEFAULT_WITHOUT_REPOSITORY = "default-without-repository";
/** The same for one whose app the agent's team does not have. */
export const DEFAULT_WITHOUT_APP = "default-without-app";
/** The code of the warning that a start could not read whether the team has its app: the default stays. */
export const DEFAULT_APP_UNREAD = "default-app-unread";
/** The code of the warning that a default is there only if the team has its app, which this command did not ask. */
export const DEFAULT_APP_NOT_ASKED = "default-app-not-asked";
/** The capability that makes an agent a member of its team. */
export const MESSAGING = "aweb.messaging";
/** The capability that reads the organisation's sessions, with the reader that the file's `memory:` names. */
export const MEMORY = "aweb.memory";

const invalid = (path, message, details) => {
  const all = { path, ...details };
  return Object.assign(oatsError("E_ORG_INVALID", message, all), { details: all });
};

/** The definition's file at `path` is all that says what its directory is: refused beside an oats-local.yaml. */
export const refuseBeside = (path, local) => invalid(path, `${path}: ${local} is in the same directory; remove one`, { local });

/**
 * The key of the repository in which a capability that declares `requiresRepository` keeps the files of a soul of
 * the organisation `workspace`: the soul's own, or for a soul from a package the first that the file lists for
 * the whole organisation. null when there is none.
 */
export const repositoryOfSoul = (workspace, soul) => (typeof soul.package === "string" ? workspace.repository : soul.repoKey);

/** The definition in `bytes`, the file at `path`; refused (E_ORG_INVALID) with every problem it has. */
export function readOrganisation(bytes, path) {
  const read = parseOrgDefinition(bytes);
  if (read.valid) return read.definition;
  const said = read.problems.map((p) => `${path}${p.line ? `:${p.line}` : ""}: ${p.pointer ? `${p.pointer}: ` : ""}${p.message}`);
  throw invalid(path, said.join("\n"), { problems: read.problems });
}

/**
 * The workspace value of `definition`, the file at `path`. Its members are the repositories the file lists,
 * for the organisation or for a team. A soul's teams are those that offer it from what they may offer: the
 * organisation's repositories, a package, or the team's own repositories. A default capability comes from the
 * first of the organisation's repositories that has it, else from a package. `builtin` is the kernel's own
 * package requests, whose versions the file cannot change: what comes with aweb. Every soul's messaging is
 * MESSAGING, from there, and a team offers a soul that comes with aweb as it does a repository's. A start
 * never takes an agent into ADMIN, so that team offers none. `keyOf(ref)` is a repository's key,
 * `capabilitiesOf(ref)` the names of the capabilities in it (asked only when the file names defaults).
 * `fileSettings` is what the file itself sets for a capability, `{ <capability>: { at, settings } }`, which the
 * resolver merges as this machine's own (lib/resolve.mjs): the session reader, for MEMORY.
 */
export async function organisationWorkspace(definition, path, { keyOf, capabilitiesOf, builtin }) {
  for (const { id } of definition.packages) {
    if (Object.hasOwn(builtin, id)) throw invalid(path, `${path}: packages: ${id} comes with aweb; remove it`, { package: id });
  }
  const members = new Map();
  for (const ref of [...definition.repositories, ...definition.teams.flatMap((team) => team.repositories)]) members.set(keyOf(ref), ref);
  // Souls are keyed by their repository's last name (lib/teams.mjs teamKeyOf): two alike would be one.
  const byName = new Map();
  for (const key of members.keys()) {
    const name = memberNameOf(key), other = byName.get(name);
    if (other) throw invalid(path, `${path}: ${other} and ${key} have the same last name; rename one`, { keys: [other, key] });
    byName.set(name, key);
  }
  const offers = new Map();
  const reposOf = (refs) => refs.map((ref) => memberNameOf(keyOf(ref)));
  const shared = reposOf(definition.repositories);
  for (const team of definition.teams) for (const soul of team.name === ADMIN ? [] : team.souls) {
    const from = soul.includes("/") ? soul.slice(0, soul.indexOf("/")) : null;
    const owner = from && ![...shared, ...reposOf(team.repositories)].includes(from)
      && definition.teams.find((other) => reposOf(other.repositories).includes(from));
    if (owner) throw invalid(path, `${path}: teams: ${team.name} cannot offer ${soul}, which is in ${owner.name}'s own repository`, { team: team.name, soul });
    const keys = soul.includes("/") ? [soul]
      : [...[...definition.repositories, ...team.repositories].map((ref) => memberNameOf(keyOf(ref))), ...Object.keys(builtin)].map((from) => `${from}/${soul}`);
    for (const key of new Set(keys)) offers.set(key, [...(offers.get(key) ?? []), team.name]);
  }
  const capabilities = {};
  if (definition.defaultCapabilities.length) {
    const held = await Promise.all([...new Set(definition.repositories.map(keyOf))].map(async (key) => [key, await capabilitiesOf(members.get(key))]));
    for (const name of definition.defaultCapabilities) {
      capabilities[name] = { from: held.find(([, names]) => names.includes(name))?.[0] ?? "package" };
    }
  }
  return {
    schemaVersion: 2,
    name: definition.organization,
    organisation: definition.organization,
    members: [...members.values()],
    shipped: Object.keys(builtin),
    repository: definition.repositories.length ? keyOf(definition.repositories[0]) : null,
    packages: { ...Object.fromEntries(definition.packages.map(({ id, version }) => [id, version])), ...builtin },
    teams: Object.fromEntries(definition.teams.map((team) => [team.name, { team: team.teamId }])),
    souls: Object.fromEntries([...offers].map(([key, teams]) => [key, { teams, ...(teams.length === 1 ? { default: teams[0] } : {}) }])),
    defaults: { messaging: { [MESSAGING]: { from: "package" } }, capabilities },
    ...(definition.sessionReader ? { fileSettings: { [MEMORY]: { at: "aweb-org.yaml#/memory", settings: { reader: definition.sessionReader } } } } : {}),
  };
}

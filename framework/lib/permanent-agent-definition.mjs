// Permanent selection is pinned to the bytes named by the verified applied
// organization record. The on-disk file locates the declaration, not authority.
import { readFileSync } from "node:fs";
import { dirname } from "node:path";
import { oatsError } from "./errors.mjs";
import { gitRead } from "./instance-git.mjs";
import { ORG_FILE } from "./deployment-path.mjs";
import { readOrganisation } from "./organisation.mjs";

const COMMIT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const DECLARED_NAME = /^[a-z0-9][a-z0-9-]{0,126}$/;
const STABLE_ID = /^did:aw:[1-9A-HJ-NP-Za-km-z]+$/;
const unavailable = (message) => oatsError("E_PERMANENT_AGENT_UNAVAILABLE", message);

export function permanentSelection({ name, team, soul, runtimeName }) {
  if (name === undefined) return undefined;
  if (typeof name !== "string" || !DECLARED_NAME.test(name) || typeof team !== "string" || !team) {
    throw oatsError("E_BAD_ARGS", "a permanent agent needs --permanent <declared-name> and an explicit --team <label>");
  }
  if (runtimeName !== undefined) {
    throw oatsError("E_BAD_ARGS", "--name cannot be used with --permanent; the team declares the permanent agent's identity");
  }
  return { name, team, soul };
}

function selectDefinition(definition, { name, team, soul }) {
  const selected = definition.teams.find((row) => row.name === team);
  const declaration = selected?.permanentAgents.find((agent) => agent.name === name);
  if (declaration?.owner === null) throw unavailable(`permanent agent ${name} has no owner in ${ORG_FILE}, and only its owner can start it: add owner:, with that person's did:aw, and apply the file`);
  if (!declaration) throw unavailable(`${ORG_FILE} declares no permanent agent ${name} in team ${team}: add it there, under permanent-agents:, with its soul: and its owner:, and commit it`);
  if (declaration.soul !== soul) throw unavailable(`permanent agent ${name} of team ${team} has the soul ${declaration.soul} in ${ORG_FILE}, not ${soul}: start it with that soul`);
  if (!selected.souls.includes(soul)) throw unavailable(`team ${team} does not offer the soul ${soul} of permanent agent ${name}: add it to the team's souls: in ${ORG_FILE}, and commit it`);
  if (!STABLE_ID.test(declaration.owner ?? "")) throw unavailable(`permanent agent ${name} needs the did:aw of its owner as owner: in ${ORG_FILE}`);
  return { organization: definition.organization, teamID: selected.teamId, ...declaration };
}

export function locatePermanentAgent(path, selection) {
  return selectDefinition(readOrganisation(readFileSync(path), path), selection);
}

// The native prepare owner supplies the verified published definition
// commit and agent binding. The checkout alone supplies neither.
export function verifyPermanentAgentDefinition(path, selection, binding) {
  const commit = binding?.definition_commit;
  if (typeof commit !== "string" || !COMMIT.test(commit)) {
    throw unavailable("the current applied organization record has no definition commit");
  }
  const cwd = dirname(path);
  const object = gitRead(cwd, ["--no-replace-objects", "cat-file", "blob", `${commit}:./${ORG_FILE}`], { encoding: "latin1" });
  if (!object.ok) throw unavailable("the applied definition's exact Git object is unavailable here");
  const committed = Buffer.from(object.out, "latin1");
  if (!committed.equals(readFileSync(path))) {
    throw unavailable(`${ORG_FILE} here differs from the applied one, and an agent starts only as applied: aweb org plan shows the difference, and aweb org apply applies it. Then run this again`);
  }
  const declaration = selectDefinition(readOrganisation(committed, path), selection);
  if (binding.organization !== declaration.organization || binding.team_id !== declaration.teamID ||
      binding.name !== declaration.name || binding.soul !== declaration.soul || binding.address !== declaration.address ||
      binding.owner_did_aw !== declaration.owner || !STABLE_ID.test(binding.did_aw ?? "") || binding.did_aw === binding.owner_did_aw) {
    throw unavailable("the verified permanent identity and owner do not match the exact applied declaration");
  }
  return declaration;
}

// Only the explicit launch path calls this, after supplying the paired
// client's verified binding as the host settings in its own resolution.
export function withPermanentSelectionOrigins(resolution, messaging) {
  const payloadOrigins = resolution.payloadOrigins;
  const origins = Object.fromEntries(Object.entries(payloadOrigins[messaging]).map(([path, origin]) => [
    path,
    path.startsWith("/permanent_run/") && origin.kind === "host"
      ? Object.freeze({ ...origin, at: "aweb spawn --permanent" })
      : origin,
  ]));
  return Object.freeze({
    ...resolution,
    payloadOrigins: Object.freeze({ ...payloadOrigins, [messaging]: Object.freeze(origins) }),
  });
}

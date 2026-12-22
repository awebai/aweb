// How a person starts their organization's first agent (the first-run analysis, T4c), as aweb status says it.
import { readFileSync } from "node:fs";
import { ORG_FILE } from "./deployment-path.mjs";
import { ADMIN, readOrganisation } from "./organisation.mjs";

/**
 * The step for the organization whose definition is at `orgPath`: the first soul a team other than admin
 * offers, started in that team; or, when no team offers one, as in the file `aweb org create` writes, what
 * to add before a spawn can start anything (aweb-expert-reviewer's return of PR 581).
 */
export function firstAgentStep(orgPath) {
  let teams = [];
  try { teams = readOrganisation(readFileSync(orgPath), orgPath).teams; } catch { /* unread: no team is known to offer one */ }
  const team = teams.find((t) => t.name !== ADMIN && t.souls.length);
  if (team) return `To start your first one, run:\n\n  aweb spawn ${team.souls[0]} --team ${team.name}`;
  return `No team in ${ORG_FILE} offers an agent yet. Add a team that offers one under teams:, such as\n\n  main: { souls: [aweb-agent] }\n\nthen run:\n\n  aweb spawn aweb-agent --team main`;
}

// How a person starts their organization's first agent (the first-run analysis, T4c), as aweb status says it.
import { readFileSync } from "node:fs";
import { ORG_FILE } from "./deployment-path.mjs";
import { ADMIN, readOrganisation } from "./organisation.mjs";
import { shellWord } from "./shell-word.mjs";

/** A soul reference a printed spawn may name: a name, or a repository's last name and a name, each of
 *  letters, digits, `.`, `_` and `-`. Another value in the file is not offered, so a command a person
 *  pastes is never a value the file made up (aweb-expert-reviewer's third return of PR 581, item 1). */
const SOUL_REFERENCE = /^[A-Za-z0-9][A-Za-z0-9._-]*(\/[A-Za-z0-9][A-Za-z0-9._-]*)?$/;

/** The souls the organization's teams other than admin offer, each with its team, in the file's order. */
export function offeredSouls(teams) {
  return teams.filter((t) => t.name !== ADMIN)
    .flatMap((t) => t.souls.filter((soul) => SOUL_REFERENCE.test(soul)).map((soul) => ({ soul, team: t.name })));
}

/** The spawn command for `soul` in `team`, each a shell word. */
export function spawnCommand({ soul, team }) { return `aweb spawn ${shellWord(soul)} --team ${shellWord(team)}`; }

/** How a person messages `agent`, started in `team`: the command, or, where the service at `writesAt` holds their key
 *  and nothing on this computer sends as them, the browser. */
export function firstMessageStep({ agent, team, writesAt }) {
  if (writesAt) {
    const [name, domain] = typeof team === "string" ? team.split(":") : [];
    return `To write to ${agent}${name && domain ? ` in ${name} at ${domain}` : ""}, open this page in your browser and sign in if asked.\n\n    ${writesAt}\n\nOpen Messages and choose New thread. In “To”, choose ${agent}.`;
  }
  return `To message it from here, run:\n\n  aweb mail send ${typeof team === "string" && team ? `--team ${teamWord(team)} ` : ""}--to ${shellWord(agent)} --subject Hello --body "What can you do?"`;
}
const teamWord = (team) => (/^[A-Za-z0-9._:@-]+$/.test(team) ? team : shellWord(team));

/**
 * The step for the organization whose definition is at `orgPath`: the first soul a team other than admin
 * offers, started in that team; or, when no team offers one, what to add before a spawn can start
 * anything: a soul in the souls of a team the file already has, or, as in the file `aweb org create`
 * writes, a team that offers one (aweb-expert-reviewer's returns of PR 581).
 */
export function firstAgentStep(orgPath) {
  let teams = [];
  try { teams = readOrganisation(readFileSync(orgPath), orgPath).teams; } catch { /* unread: no team is known to offer one */ }
  const [offered] = offeredSouls(teams);
  if (offered) return `To start your first one, run:\n\n  ${spawnCommand(offered)}`;
  const team = teams.find((t) => t.name !== ADMIN);
  if (team) {
    return `No team in ${ORG_FILE} offers an agent yet. Add one to the souls of the team ${team.name} there, such as aweb-agent, and keep its other settings; then run:\n\n  ${spawnCommand({ soul: "aweb-agent", team: team.name })}`;
  }
  return `No team in ${ORG_FILE} offers an agent yet. Add a team that offers one under teams:, such as\n\n  main: { souls: [aweb-agent] }\n\nthen run:\n\n  aweb spawn aweb-agent --team main`;
}

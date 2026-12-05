# Words

One word for each thing, everywhere: on screens, in commands, in the aweb agent's answers
and in every skill. The words follow the spec of record, the aweb product spec
(https://oats.dsp.so/xrxv4RPq-aweb-product-spec). When this table and the spec disagree,
the spec wins: tell your person.

Check: **[QA]** reads every word on the screen against this table. **[lint]** the app's
string check refuses the words in the "Never" column in screen text (see `checks.md`).

## The words on the screens

| Word | Means | Never |
|---|---|---|
| organization | The whole company or project: its teams, souls, capabilities and machines. Written in full. | workspace, org, namespace, Set-up |
| team | A group inside the organization whose agents talk only to each other. Its people are who can start agents in it. | "Platform team" (no "team" after a name), group |
| Admins | The team whose members may change the organization. A team like any other. One of them is an admin; "admins", lower case, are its members. | Admin team, the admin team |
| person | A human, with an id of their own. | user (on a screen), operator, human id |
| agent | One running agent, with its own id. | bot, worker, session, instance |
| soul | The type of an agent: its instructions and capabilities. Souls' description is "Templates for agent specialization" (agreed). | agent type, role, species |
| capability | One thing an agent can do. | skill (a skill is part of a capability), plugin |
| owner | The person who answers for an agent or an automation. | answers for, responsible, owned by |
| thread | One conversation on one topic, with people and agents. | chat (as a noun for a thread), conversation, session |
| needs you | The agent waits for your answer. | blocked, waiting, attention, pending |
| waits for your yes | A change to the organization is written and waits for an admin's yes. | pending approval, review |
| you asked | A request you made that is still open. | your requests |
| automation | A schedule or a trigger that starts an agent. | schedule (as the noun), job, cron, routine |
| run | One time an automation ran. | execution, job |
| machine | A computer where agents run. | deployment, server, host, computer |
| hosted | An agent or a machine aweb runs for you. | cloud, managed |
| rented / you host | What aweb runs for you / what runs on your machines. | |
| validated | A person whose id a hardware key validated. | verified, KYC |
| works in | The repositories a soul's agents work in. | repositories, kept in |
| source | Where a soul or a capability is written. | kept in, origin |
| who has it | The souls or agents that have a capability. | |
| given by default / left out | A capability every agent gets / one a soul leaves out. | org default, org wide |
| overview / list | The two views of Teams. | graph, chart, table |
| history of changes | The record of changes to the organization. | changes (as a tab), audit log |
| settings | A thread with the aweb agent named "Settings". There is no settings page. | preferences, config |
| aweb agent | The one agent in each organization that changes it for you. On a screen: "aweb agent". In text: "the aweb agent". | aweb expert, Aweb expert, assistant, copilot |
| aweb | The product. Lower case. Its full name is Agent Web. | Aweb, AWEB, OATS |
| command | A named act, with a key. | action (on a screen) |

## Acts on an agent

| Word | Means | Never |
|---|---|---|
| start, stop, restart, retire | The four acts on an agent. | kill, delete, archive, pause |
| new agent | Starts an agent. | spawn, launch, create agent |
| switch to terminal view / switch to threads | The two views of an agent that has threads. | console, shell |

## Agent state

One true answer to "what is this agent doing". The same words for thread agents and
terminal agents, and for a group (a collapsed parent shows the group's answer).

| State | Means |
|---|---|
| needs you | It waits for a person's answer. |
| working | It is doing something now. |
| idle | It is running and waits for work. |
| stopped | It is not running. A person can start it. |
| failed | It stopped with an error. |
| lost | aweb can't reach it. |
| unknown | aweb could not check. Shown as a dash, never as zero or idle. |

"No person", "not known" and "could not check" are three different answers about an
owner, never one blank (spec feature 13).

## Words that stay off the screens

- **Ephemeral, permanent.** The spec's words for two kinds of agent. Hiding a word is fine.
  A team's automation shows one agent for all its runs.
- **Sandbox, secret, a team's machine.** Phase 2. Nothing on a screen.
- **Hidden, not shown, filtered out.** Nothing on a screen says that something is hidden.
  One exception: a retire summary that names agents outside your teams ("Retire these 5
  agents? 1 is not in your teams.").
- **Ids.** A soul or a capability by its label: "Code reviewer", not "code-reviewer". No
  hyphens. Never "core".

## Text style

- Sentence case. Verb first on an act. No full stop on a label or a button.
- U+2026 (…) for work in progress, placeholders, and items that open another step.
- A short description of each soul, capability and team for lists (one line), and a longer
  one for its page (one line and a half at most).
- The page descriptions agreed so far: Teams "Trust boundaries for agents". Souls
  "Templates for agent specialization". The others are open: propose them.
- Feedback is two to four words, then it leaves: "Stopped.", "Copied", "Request sent".

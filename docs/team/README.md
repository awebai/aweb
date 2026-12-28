# A shared team: souls and rules for a product of more than one person

**A draft.** Several persons make one product, in one organisation in aweb. Each person has a team in it, and a seat in one common team. All teams start from the souls and rules of this set, work on one line of code, and share one Task system.

| The path | It holds |
|---|---|
| `oats-package/souls/` | The souls: `kingsley` (coordinator); three leads: `aweb-expert` (aweb itself), `ui-expert` (the app and the onboarding), `coordination-expert` (how people and agents work together); `weasley` and `luna` (developers); `moody` (reviewer). Each is `AGENTS.md` (the text) and `soul.yaml` (its settings and the capabilities that it loads) |
| `oats-package/capabilities/` | The shared rule texts, each a capability `team.<name>`: an `oats.json` and one text in `injects/` |
| `oats-package/capabilities/shared-work/` | A product of more than one person: whose word counts, who decides, the second yes, how the teams meet. Each soul of the set names it in its `soul.yaml`. Its part "Yours" is an empty form |
| `oats-package/capabilities/tasks-work/` | The commands of a shared Task system. Its command, `awork`, is in `awork/` |
| `docs/team/person/TEMPLATE.md` | What one person's own part holds. Each person fills it for themselves, in a private place |
| `docs/team/org/aweb-org.yaml` | The form of the organisation's file: a team for each person, and the common team. Placeholders only |

"The person" in these texts is the one human that an agent answers to.

## How the set reaches each team

The souls and the rules are one package, `aweb.team`. The organisation's file names it at one full commit, so all teams run the same version, and a push to the repository changes nobody's agents. A new version is one changed line in that file, and every person says yes to it: `oats-package/capabilities/shared-work`, "A new version of these rules". In the file and in a start, a soul of the package is `aweb.team/<soul>`.

## How one person's part reaches their agents

An agent has two layers. The shared layer is its soul and the rule texts, from this set, the same for all teams. The person's layer comes from the machine that the agent runs on: the file that every agent of that person reads at its start, and that person's launch settings. So no person's own text is in a shared place.

## What you fill, and where

Nothing that names a person, an account or a private repository is filled in this set: a shared repository can be public.

- **Agreed one time by the persons, and kept the same in each person's own part:** "Yours" of `oats-package/capabilities/shared-work`; "Yours" of `oats-package/capabilities/leading`, where it names a person or an account; and the rows of the souls' tables that name a private repository (`docs/team/person/TEMPLATE.md`, "The same for all teams").
- **By each person alone, in their own part:** how they want to be written to, the models of the roles, and the two programs that the organisation's file names as readers (of the Tasks, and of the session log). The file names one command for all, and each machine has its own program under that name.
- **In the organisation's file:** the form `docs/team/org/aweb-org.yaml`. The filled file is one for all persons, and it stands in the shared repository, which can be public: here it is `organisation/aweb-org.yaml`. So it holds the name of each person's team, and no machine, no key, no address and no start setting (`launch:`) of anybody. Whose yes a change of it needs: `oats-package/capabilities/shared-work`, "Who decides".
- **Later:** the one vision of the shared product. It then gets its line in the `soul.yaml` of `kingsley`, the three leads and `moody`.

## What a text expects

- The aweb client as `"$AWEB_STANDING_CLIENT"`, and an app that draws threads, questions and the pin.
- For each repository, a root `AGENTS.md` with its own facts: what to protect, the fast check, the full tests, how to show a screen.
- `coordinating` uses the commands `aweb coordinators …` (the coordinators' channel and the warm coordinator), `agents` uses `refresh --live`, and `leading` and `teams-craft` name the capability `aweb.memory`. They are not in every release of aweb.
- `agents` names the commands `refresh`, `stop` and `start`. How new rules reach a running agent is yours to set up.
- `building-ui` speaks of a preview named "Next": one live preview of everything in work. Where you have none, it says what to do.

## What this form does not have

An agent that `aweb spawn` starts is in one team and has no address of its own, so it does not mail an agent of another team (`docs/work-across-teams.md` of aweb describes the identities that do). So each person has one lasting agent in the common team, the seat, and only the seats mail across the teams. One person does not see another person's agents or threads in the app. The teams meet in the Task system, on the pull request and in the common team. A seat and its person's coordinators pass a thing to each other by a line in the coordinators' channel, so they run on one machine. This way is read in aweb's documents, and was not run yet. Nothing wakes a coordinator for a record in the Task system: it reads what waits before it starts a thing, and by a timer.

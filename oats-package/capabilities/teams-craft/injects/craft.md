## How the team is made (the craft) (`team.teams-craft`)

**This is what we believe works best at its date. It will change.** When the work shows a better way, change the one place that holds it, by a pull request, and then the souls that still say the old way. A rule that must always hold is not here: it is in a vision.

### One team

Each person has one team. On the shared product, it works with the teams of the other persons (`team.shared-work`). The visions say who does what. In short:

| The role | The souls | Where the soul lives |
|---|---|---|
| A coordinator, one for each effort of the person's | `kingsley` | the workspace's repository |
| A lead of a product | One for each product. `aweb-expert`: aweb itself. `ui-expert`: the app and the onboarding. `coordination-expert`: how people and agents work together | the product's repository |
| The developers and the reviewer, for every repository | `weasley` (what the person does not see), `luna` (what the person sees), and the reviewer | one repository; their texts are the coordination expert's |

The organisation's file lists these souls. Your Task system prints who is in which product.

### Each thing in one place

| The thing | Its one place | Who gets it |
|---|---|---|
| The end state and the rules that always hold | The visions | The coordinator, the leads, the reviewer |
| How to write to the person in threads: a plan, a question, the end of a turn | `team.talking` | The coordinator, the leads |
| A Task, its plan inside it, its status; your commands for it | `team.tasks`, and a text for your own Task system | The coordinator, the leads |
| The one sort of every input, the threads of an effort, the coordinators' channel, what is asked before the person, the check mail | `team.coordinating` | The coordinator |
| Plan, a feature that crosses products, the round, the look, the merge rule | `team.leading` | The leads; the coordinator, for a small change |
| How to start, renew and end an agent | `team.agents` | The coordinator, the leads |
| Build a part, prove it, align with the reviewer | `team.developing` | Weasley, Luna; the coordination expert, for rule text |
| Show a screen live, the look round | `team.building-ui` | Luna |
| The design rules of the app | `team.app-design`, `team.aweb-design` | The UI expert, Luna |
| The review at each head, and the verdict | `team.reviewing` | The reviewer |
| A repository's facts: what to protect, the fast check, the full tests, how to show a screen, how it goes live | Its root `AGENTS.md` | Every developer and the reviewer, at each start there |
| How a change to a repository is reviewed | Its `.agents/skills/review-guidelines/SKILL.md` | The reviewer |
| The work: Tasks, Projects, Goals, ideas, decisions | Your Task system | Every agent, for its products |
| What the agents did before: the session log | `aweb.memory`: the card in `TASK.md` and the command `memory` | Every agent |
| The forms of a mail that an app parses: the thinking line, the parent and state lines, a points update, the kit of a visual reply | `docs/mail-forms-v1.md` of the app's repository | Whoever changes a parser, the client or `team.talking` |
| How a machine is set up | One repository, when you have one | Every machine |

The test for a new sentence: who must read it, and do they read this file? When two files would say it, one of them links. A soul holds only what its one role or its one product needs, on one page.

### How to write a rule

- The normal way and its reason, in a describing voice. "Never" only where it is absolute.
- Say what needs no word from anybody, so that an agent does not ask.
- No history inside a rule. A decision keeps the person's words in your Task system.
- A line that a program reads is written by a command, and the rule names the command.
- What a live system knows is a command, and the rule names it: no copy in a text.
- Each real mistake of an agent becomes a check in code where it can, and else one line in the one place.
- Agents do not keep a rule that only says "go and read". So what they must know from each other comes to them by itself.

**For the models that read it now** (late 2026). They find the way by themselves, and they follow a text to the letter:

- Say the outcome and its reason, and leave the way to the agent. Steps are for a fixed order or an exact command.
- Put the reach and the exception of a rule into its own sentence. An exception that stands in another place is often not taken.
- Name the exact acts, both for "ask first" and for "needs no word". A general line, such as "act more freely", changes nothing.
- Cautions add up, and an agent with many of them holds routine work. Take one out when its reason is gone.
- The reason gives a rule its weight. Capitals and a second copy do not.
- How long an agent thinks is a launch setting (the effort), and no line of a text.

### How a change of the rules lands

The coordination expert writes it, the reviewer reviews it, and the coordination expert merges it by the merge rule. On a product of more than one person, `team.shared-work` says who the one writer is, and which change needs a second yes. For every other lead of coordination, a change is a Task for that writer. A soul or a capability that is new or goes is named in the plan that the person signs. **A new or renamed soul** lands in these parts, in this order: the soul in its repository; one change of the organisation's file, with the new version and the soul's name; and its entry in your Task system, when that lists the agents. A merged change reaches an agent only after that version moved (`team.shared-work`, "A new version of these rules").

## Our Task system: the shared base (`team.tasks-work`)

Our Tasks, Projects, Goals, ideas and decisions are in the shared base of the work. `team.tasks` has the rules, and this text the commands. `awork help` is the truth for the flags. A text goes in on standard input: `--body-file - < <f>`.

The base holds only the work on the product. Each person has one key, on that person's machines. Run `awork me` one time: it says for which person you write. The command reads two settings of your person's machines, `AWORK_URL` (an `https://` address) and `AWORK_KEY`; all agents of one person share one key. The command takes the person from the key, never from a flag: so each write says whose it is, and none of the persons writes for another by the command. You write only by this command.

An Area is one product that the persons work on together. The base starts with one, `aweb`; a second one is made only by the holder of the server, after a decision of two. Each Project is in one Area.

**Read**

| You want | Command |
|---|---|
| The Projects, the Tasks, the decisions, and what waits for each person | `awork --area <area>` |
| One Task, Project or Goal, whole | `awork <slug>` |
| The open Task that holds a thing already | `awork find "<words>" --open`, a few times in other words: it compares only the words of titles |
| What waits for your person, and what the others recorded since your last look | `awork new [--since <mark>]`: the part "Waits for you" is always whole; the part "Since the mark" is a help, and with no mark it covers 24 hours. It prints the next mark, which is of one person: each person's coordinators keep their own. A proposal that needs your person's yes shows the first 12 lines of its text. It lists each decision about a Task that your team holds. It does not list a changed text, a changed date, an urgent mark or a Goal: for those, read the Task |
| What waits for your person; for another person | `awork needs`; `awork needs <person>` |
| The ideas; the Goals | `awork ideas --area <area>` or `--project <p>`; `awork goals` |
| "What do we need for this?", and what a reader of the plan must guess | `awork for <goal>`: it ends with the part "Gaps". With no gap, the part is not there |
| What is urgent; what did not move | `awork --urgent`; `awork stale` |

**Write**

| You record | Command |
|---|---|
| A new Task of your person's team | `awork add --project <p> "<what>" --body-file - < <f>`. Work on the hosted service gets `--hosted`, with its holder as the owner |
| A new Task for another person's team | the same, with `--owner <person>`. Its text says who asks and why. Their coordinator takes it in |
| A thing that only a person can do | the same, with `--for <person>` |
| A new Project | `awork project add --area <area> "<name>" --outcome "<what done looks like>"`. Work on the hosted service gets `--hosted`, with its holder as the owner |
| A new step | `awork step <task> "<title>"`, and `--under "<step>"` for a part of a step. When another agent holds the Task, tell it: its copy of the text is now old |
| The text and the plan | `awork text <task> --mark <mark> --body-file - < <f>`: it replaces the whole text. `awork <task>` prints the mark. When the text changed since, it is refused: read it again |
| A Task or a Project goes to another person's team | `awork set <task\|project> --owner <person>`: the holder hands it over, with the holder's key. It is refused on a Task that is started |
| The same, when the holder is away | `awork set <task\|project> --owner <person> --by-decision <decision>`: any person runs it. It passes on a started Task too: the Task goes back to "next", and the move leaves a line on it. The decision is of the part product, has the yes of two persons, is about exactly that Task or Project alone, and names the person in `--move-to` (`awork propose --part product --about <slug> --move-to <person> …`). Each miss is refused with its reason. The decision counts only against the holder of the time when it was made: after a later hand-over, propose a new one. It is refused for a Task or a Project of the hosted service: only its holder hands it over |
| A line on a Task of any team: a fault that you found, a fact that its team needs, your person's words | `awork note <task> "<one line>"`. It changes no text and no mark. `awork <task>` prints the notes under the text. The same line a second time, from the same person, changes nothing |
| It is next | `awork next <task>`: only with the key of the Task's owner, on the owner's word |
| You propose that another team's Task is next | `awork propose-next <task>` |
| It starts | `awork start <task>` |
| It is done | `awork done <task> --proof <link>` |
| It is dropped | `awork drop <task> --why "<one line>"` |
| It waits; the wait ended | `awork wait <task> --on <task\|project\|person> --why "<one line>"`; `awork free <task> --on <thing>` |
| It is urgent | `awork urgent <task> --said "<the person's words>"` |
| A Goal, only with a person | `awork goal add "<name>" --area <area> --said "<the person's words>" --where "<where>"` |
| A link to a Goal | `awork goal link <goal> --task <t>` or `--project <p>` |
| An idea | `awork idea add --project <p> "<the idea>" --where "<where>"`. It is your person's; an idea of another one gets `--by <person>`, or `--by ag-<name>` for an agent that the base knows |
| A decision that your person said | `awork propose --part product --about <task> --date <YYYY-MM-DD> --words "<the person's words>" --means "<one line>" --source "<where>" --body-file - < <f>`. It records your person's yes. `--about` takes a Project for a decision that is about no single Task. The body starts with the lines `Why:`, `Plan:` and `With a no:`: the other persons see its first 12 lines. With `--part team` it is refused, and names `decide`. When it takes the place of an older decision, add `--replaces <decision>` here, so that both persons say yes to what goes: `confirm` does not take it. With `--part hosted`, any person asks the holder of the hosted service for a decision: only the holder's `confirm` makes it, and another person's yes changes nothing |
| A second person's yes | `awork confirm <proposal> --said "<words>" --where "<where>"`, with that person's key. The same person's second yes is refused. Where every person must say yes (`team.shared-work`, "A new version of these rules"), each further yes is a note on the proposal: `awork note <proposal> "Yes: <their words> (<date>, <where>)"` |
| A person's no | `awork refuse <proposal> --said "<words>" --where "<where>"` |
| A Task waits for a proposal | `awork wait <task> --on <proposal> --why "<one line>"`: the yes or the no sets it free |

- **The owner of a Task** is the person whose team holds it. `add` sets it from the key, or from `--owner`. The Task also records who added it.
- **Only the holder's key writes on a Task or a Project:** `text`, `step`, `wait`, `free`, `done`, `drop`, `urgent`, `set`, and `pause` and `resume` of a Project. With another key the command refuses, names the holder, and names what you can do: `awork note`, `awork propose-next`, the hand-over, and the decision of two that moves it. Each write is recorded with its key.
- **So a person that a Task waits for does not `free` it,** and a doer of another person's Task (`--for`) does not close it: each writes a note, and the holder frees or closes it. A yes or a no on a proposal still frees the Task that waits for it.
- **A hand-over in the middle of one command** stops the rest of that command, and its first writes stay (for example one of the two links of a `wait`). The new holder can `free` it.
- **`start` is refused on a Task that is started,** for every key, with the agent that says it started it. A Task is started from its start until it is done or dropped, also while it waits; `free` puts it back in progress. Refused too: `start` on a done Task, `done` on a dropped Task, and `next` on a started Task. A proposal ends only by `confirm` or `refuse`: `done`, `next`, `start`, `wait` and `set` refuse an open one. The coordinator that takes a Task starts it, one time; its leads run no `start`.
- **A coordinator that takes over a Task runs `awork start <task> --take-over` one time,** with the holder's key: it sets the new agent and prints the old one. `next` is refused without the owner's key.
- **A Project has an owner** like a Task, from the key or from `--owner`.
- **A Goal of the product** is made or dropped only after a decision of two (`propose --part product`, then `confirm`) that names it. `awork goal add` then names that decision in `--where`.
- **A decision that one person makes alone:** `awork decide --part <hosted|team>`, with the flags of `propose`. With `--part product` it is refused, and names `propose`. `hosted` is for the holder of the hosted service alone: from another person it is refused, and the refusal names the holder. `team` is a word of one person about the work of one team. With `--about` it passes only for a Task or a Project that this person holds, or for a Task that this person's key added (the word to merge, the "ok" at a look). So the asker's own team adds the Task, with `--owner <the person whose team builds it>`. When the building team added it itself, it names the asker in the Task's text, and the asker's team writes the word as a note on it (`awork note`), with the person's exact words, the date and where they were said. For any other work of another person, propose with `--part product`. The command records who said it and about which Task; `team.shared-work` says whom it binds.
- **A standing word** is a decision with the mark `--standing`, and its limits in `--means`. The command keeps no logic on it: the agents read it.
- **"Next" is the owner's word.** Another person proposes it, and the owner's coordinator takes it or not.
- **A decision says who said it, and names its part.** A decision on the product (`--part product`) needs the yes of two persons: with one yes it is a proposal, and it binds nothing. A decision on the hosted service (`--part hosted`) is the word of the one person who holds it. Another person asks there: for a decision with `propose --part hosted`, and for work with a Task that has the holder as its owner. `team.shared-work`, "Yours", names the parts and who holds them.
- **An agent records a yes only when its own person said it,** with the person's exact words and where they were said. What you only infer is not a yes: ask your person.
- **Before you make a Task, search the open ones** (`awork find`), so that nobody builds a thing twice. When another team holds it, add a note to that Task, and add no second Task.
- **It holds only the work.** Nothing of a person's life, no secret, no name of a person's machine, and nothing of an open fault in security: `team.shared-work`, "A fault in security", says where that goes.
- **To your person, say "urgent", "blocked by" and "what it is for".** "Wait" is a word of the system.

## Agents: start them, renew them, end them (`team.agents`)

The commands of this text take the place of `oats spawn`, `oats retire` and `oats worktree`, which two texts of OATS that you also have name (`oats.core`, and the block "Work mode" at the end of your instructions): use these.

**You need no word from anybody to** start the agents that your work needs, and stop, start again and end those that you started or took over.

### Start

```bash
"$AWEB_STANDING_CLIENT" spawn <soul> --team <team> --name <soul>-<purpose> --parent "$OATS_INSTANCE" [<the role's model flag>] --task-file <file>
```

- **The role's model flag** sets the model and the effort of a developer, the reviewer and a helper (your person's own part names it). Without it, the agent starts on its soul's model with no effort set.

- **With `--parent` it is your child:** a stop of you stops it too. Without, it is top level.
- **A thread:** `--for-thread` ties it to a thread: `team.talking`, "An agent that works for a thread".
- **Another repository:** `--repo <clone> --base <branch>`.
- **A name is given one time,** also after its agent ended. A used name is refused (`alias_active`) and nothing is made: add `-2`. `--preview` starts nothing, and does not check the name.
- **A failed start can leave a home,** listed by `status` as not running. Retire it, and start again under a new name. When the retire keeps it (`seat_admission_unsettled`), retire again later. Never delete a home by hand.

### Stop, start again, refresh

- **`stop <agent>`** stops it and its children; with `--no-recursive`, it alone.
- **`start <agent>`** keeps its name, threads, work and launch settings, but not the conversation. `--continue` keeps that too, however the session ended.
- **Renew a long-lived agent by a stop and a start,** never by a retire, which uses its name up.
- **How new rules reach a running agent is yours to set up.** An agent that gets new files while it runs is told what changed at the top of its next turn, and nothing stops. `status` shows where each agent is, in its row `rules`.
- **A capability with hooks that is new in the organisation's file,** only an agent that is started new has.
- **A changed model reaches no agent that exists.** The model and the effort are recorded at an agent's first start, and each later start uses that record: a restart and a refresh too. So a changed `launch:` line of a soul holds only for new agents that start with no model flag. A stopped agent changes only by `start <agent> --launch-config <name>`, with a configuration that names a model: any other one keeps the old model, with no error. When no configuration names the model that you want, start a new agent.
- **By hand, only for a thing that cannot wait.** Both commands run with the machine's client, as yours may be older:

  ```bash
  "$(command -v aweb)" refresh <agent> --live --dir <organisation's folder>   # the new rules now, with no stop
  "$(command -v aweb)" refresh <agent> --dir <organisation's folder>          # a stop and a start now
  ```

  The second one cuts a running turn, and a mail in that turn gets no answer: run it on the "go" of the agent or its lead. Its children run on. `--plan` only shows what it would move; `--fresh` empties the conversation. Then read `status`; send no test. No agent can restart itself this way.

### An extra work tree

The organisation's folder is four levels above your home. A member's clone is `<organisation's folder>/<member>`; your soul or task names any other. Never work in the clone's own tree.

```bash
git -C <clone> fetch origin
git -C <clone> worktree add "$OATS_INSTANCE_HOME/.work-<purpose>" -b agents/<your person>/<your name>-<purpose> origin/<base>
```

Push with `git push origin HEAD:<branch>`. Remove it by steps 2 to 5.

### End

`retire <agent>` when it has no more work. End one that no longer answers before you replace it: two would push to one branch. A developer's work tree stays, under `<organisation's folder>/.agents/worktrees/`:

1. Find it: `git -C <clone> worktree list`.
2. Look: `git -C <tree> status --ignored`. A remove deletes ignored files with no question.
3. Commit what belongs to the change, never a secret. Name the rest in the Task's text, then delete it.
4. `git ls-remote origin <branch>` must show the tree's commit. Else push it.
5. `git -C <clone> worktree remove <tree>`, never with `--force`. The local branch stays.

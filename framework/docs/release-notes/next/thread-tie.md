## Added

- **An agent tied to the thread it works for, and its live state (feature
<<<<<<< HEAD
  `thread-tie`).** `oats spawn --for-thread <conversation_id>` (which
  `aweb spawn` hands over) takes exactly one of `--thread-title <title>` (the
=======
  `thread-tie`).** `oats spawn --for-thread <conversation_id>` takes exactly one of `--thread-title <title>` (the
>>>>>>> origin/one-organisation
  agent opens its own thread under that one) and `--doing <what it does
  there>` (it opens none), and, with `--doing` only, `--for-task <slug>`. The
  spawn records the tie in the home, `instance.json` `forThread`:
  `{conversationId, opensThread, title, doing, task}`, the title and the
  doing trimmed, with white space made one space, and cut at 60 characters.
<<<<<<< HEAD
  A stop, a start and `oats instance upgrade` keep it as it is; `--preview`
=======
  A stop and a start keep it as it is; `--preview`
>>>>>>> origin/one-organisation
  records nothing. A flag that is wrong is refused `E_BAD_ARGS` before
  anything is read or written, each case in its own words
  ([A spawn tied to a thread](../desktop-cli-api.md#a-spawn-tied-to-a-thread)).
  A routed spawn with one of the flags needs the host's feature
  (`E_REMOTE_INCOMPATIBLE`, nothing sent).
- **Two keys on every `oats status --json` instance row of this machine.**
  `forThread`: the record, checked, or `null` for a home with none or with a
  record of another shape. `liveState`: `working` or `idle` while its
  session is there, by its turn fact; `failed` when its session is not there
  and its last start did not reach a running session (a start that failed
  after it tried to launch, a provider launch with no recorded outcome that
  no command is making, or a quarantined home); `stopped` when its session
  is not there and nothing failed; `null` when the row cannot tell whether
  its session is there and no failure is known
  ([the rows](../desktop-cli-api.md#row-for-thread)). A start that fails
  after it tried to launch records it in the home's kernel file
  `.oats-start-failed.json`, never in `instance.json`; the next start that
  succeeds removes it. The text of status does not change.
- **A spawn in an organisation's directory records the souls of the agent's
  team that may hold top-level threads** (`instance.json`
  `teamTopLevelThreads`: the sorted names of the souls its team offers whose
  `threads.topLevel` is `true`, `[]` for none). There is no record outside an
  organisation's directory, for a team `aweb-org.yaml` does not list, or when
<<<<<<< HEAD
  a soul the team offers could not be read on this host. The aweb client
  reads it beside `topLevelThreads`, and refuses a new thread with the person
  that names no parent (`thread_needs_parent`) for an agent whose soul says
  `false` while its team has a soul that says `true`
  ([aweb-threads.md](../aweb-threads.md#who-may-hold-a-top-level-thread)).

## Changed

- **`oats instance upgrade --members` (`aweb refresh`) writes
  `teamTopLevelThreads`** whenever it is not what `aweb-org.yaml` and the
  souls say now, also when nothing else moved: its plan's
  `teamTopLevelThreads: {from, to}`, null for no record, and its text says
  `team's top-level threads: <from> → <to>`. When a soul the team may offer
  cannot be read on this host, the record stays as it is; an undo restores
  the previous home's ([upgrading.md](../upgrading.md)).
=======
  a soul the team offers could not be read on this host; only the spawn
  writes it. The aweb client reads it beside `topLevelThreads`, and refuses
  a new thread with the person that names no parent (`thread_needs_parent`)
  for an agent whose soul says `false` while its team has a soul that says
  `true` ([aweb-threads.md](../aweb-threads.md#who-may-hold-a-top-level-thread)).
>>>>>>> origin/one-organisation

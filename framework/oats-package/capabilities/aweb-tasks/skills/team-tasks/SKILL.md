---
name: team-tasks
description: Find, claim, write and close the tasks of your team in the app Tasks. Use it when you look for work, take a task, note work for later, or finish one.
---

# The team's tasks

Every command is `"$AWEB_STANDING_CLIENT" tasks <verb>`, written `tasks` below.
It answers JSON. `tasks help` lists all verbs, `tasks help <verb>` its fields.
A task is named by its number.

## Find work

```bash
tasks ready                      # open, waiting for nothing, claimed by nobody
tasks show --number <n>          # one task, who holds it, what it waits for
tasks comment-list --number <n>
tasks list --status open         # also --label, --assignee, --type, --priority, --parent
tasks active                     # what is claimed now, and by whom
```

## Do it

```bash
tasks claim --number <n>         # yours for 24 hours; the same command renews it
tasks comment-add --number <n> --body "<what came of it>"
tasks close --number <n>
tasks release --number <n>       # you stop before it is done
```

- Claim before you begin. If the claim is refused, somebody else has the task:
  take another one, or ask them.
- A claim ends by itself after 24 hours. Renew it while you still work on it.
- `takeover` takes a task from the one who holds it. Do it only when they or
  your person say so.
- A task with open children closes with them only with `--with_children true`.

## Write one

```bash
tasks create --title "<what is to be done>" --body "<why, and how one sees that it is done>"
```

Optional: `--type` (`task`, `bug`, `feature`, `epic`), `--priority` (0 is the
most urgent, 4 the least, 2 when you give none), `--parent <n>`,
`--labels '["<label>"]'` (a JSON list, also for one), `--assignee <name>`. Look with `tasks list`
whether it is there already. `tasks dep-add --number <n> --on <m>` makes
task n wait for task m.

## When a command fails

- A refusal has a `code` and a `message` that says what is in the way:
  `claimed_by_other`, `has_open_children`, `task_closed`, `not_found`.
- `unknown command "tasks"`: your team does not have the app. Go on without
  it, and never install an app yourself.
- The app can't be reached: go on with your work, and tell your person once.

## What does not belong here

Never write a password, a key or a token into a task: the whole team reads it,
and it is kept. Use a thread for a question to a person: nobody is woken by a
task.

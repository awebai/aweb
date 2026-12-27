# The Task reader, version 1

aweb knows no Task system. An organisation names one command, its **Task
reader**, and aweb asks it how an item is now: the client for a thread's card
(`aweb thread card`, [Mail and chat](mail-and-chat.md#a-threads-card)), and the
aweb app for a thread's pin. This page is the contract between the two, so that
any organisation can write a reader for any Task system. A change to it is a
change here first.

An organisation that names no reader has no Task system: a thread's open points
then stand for its work.

## Naming the reader

In an organisation's directory, `aweb-org.yaml` names it, at the top level:

```yaml
tasks:
  reader: [acme-tasks, show]
```

`reader` is 1 to 8 plain words: the command, then the arguments that come before
every call. The command is a name that is looked up on `PATH`, or an absolute
path. A word has 1 to 200 letters, digits and `@ % + = : , . _ / -`, and the
first one does not start with `-`. Any other shape is a problem of the file,
which is refused as a whole. `aweb org check --json` gives the words as
`task_reader` (`null`: the file names none), `aweb org plan` says when a
committed file changes the Task reader beside the applied one (where it cannot
compare the two, it names it among what is not compared), and `aweb org apply`
sends it nowhere.

It names a program that runs on each machine of the organisation, so whoever
may change the file chooses it. An `aweb` before this key refuses the whole file
while the key is in it: add it once every machine that reads the file is
updated.

## The call

```
<reader> <item> --json
```

`<item>` is the name that a thread's Task line carries (`aweb mail send --task`,
[The thread's Task](mail-and-chat.md#questions-in-a-thread)):
`^[a-z0-9][a-z0-9-]{0,63}$`, and never `none`. The caller checks the form before
it runs the reader.

- **With no shell.** Each word is one argument.
- **It only reads.** It is called often, by more than one program at a time.
- **In `/`,** with nothing on stdin. A reader uses no relative path.
- **With a small environment,** so that an agent and the app get the same
  answer: `PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TZ`,
  `TMPDIR`, `XDG_RUNTIME_DIR` and `SSH_AUTH_SOCK`, each when the caller has it,
  and nothing else.
- **With limits:** 15 seconds, and 4 MiB of answer. At the time limit the
  reader is killed.

## The exit status

| Exit | It says |
|---|---|
| `0` | The item, as JSON on stdout |
| `44` | The Task system has no such item. Nothing is read from stdout |
| any other | **Cannot tell.** The first line of stderr says why |

**A read that fails is "cannot tell", never "done".** So is an answer that is
late, too long, no JSON, or not of the form below. A caller then keeps what it
knew, or says that it does not know. It never takes the item as done, dropped or
gone.

**A reader that cannot give a state for an item answers "cannot tell"** (any
exit but `0` and `44`), never `done`, and never `44`: that one is only for an
item that is not there.

## One item

One JSON object:

```json
{
  "kind": "task",
  "name": "The count of open threads is right",
  "state": "in_progress",
  "waitsForPerson": false,
  "reason": null,
  "steps": [
    {"name": "Find the fault", "state": "done", "info": null, "description": null, "parts": null, "doneAt": "2026-01-05T09:00:00.000Z"},
    {"name": "Mend it", "state": "in_progress", "info": "in review", "description": "The two readers count alike.", "parts": {"done": 1, "total": 3}, "doneAt": null},
    {"name": "Your look", "state": "todo", "info": null, "description": null, "parts": null, "doneAt": null}
  ]
}
```

| Field | What it is |
|---|---|
| `kind` | `task`, an item with steps, or `project`, an item that holds other items (a project, a goal) |
| `name` | The item's name, for a person. Never empty |
| `state` | One of the five words below, for each item, also a `project` |
| `waitsForPerson` | `true` when the item waits for the person. Absent is `false` |
| `reason` | Why it waits, in words, or `null` |
| `steps` | Only of a `task`: its steps in their order; `[]` when it has none |
| `tasks`, `doneNotListed` | Only of a `project` ("An item that holds others", below) |

A caller passes over a field that it does not know. The caller has the item's
name already and knows when it asked, so the answer repeats neither. All text is
plain: no HTML, no Markdown, no link. The caller cuts a long one (a name and a
reason at 200 characters, a step's name at 120, its description at 2,000).

### The states

| `state` | The item | Owed in its thread |
|---|---|---|
| `todo` | is not started, and nothing holds it back | no |
| `in_progress` | is worked on now; for a `project`, it is active | **yes** |
| `waiting` | cannot go on now: it waits for a person, for another item, or for a day | no |
| `done` | is finished | no |
| `dropped` | will not be done | no |

`waiting` is apart from `todo`. A Task system with one word for both gives
`waiting` where it knows that something holds the item back, and else `todo`.
An item that is worked on while a part of it waits is `in_progress`, with
`waitsForPerson` or `reason`.

### The steps

A step is one line of the item's checklist, and a part is one line under a step:
one level, and a part has no parts.

| In a checklist | `state` of the step |
|---|---|
| `- [ ]` | `todo` |
| `- [~]` | `in_progress` |
| `- [x]` | `done` |

Each step has `name`; `state`, one of these three; `info`, where it stands in
some words, or `null`; `description`, or `null`; `parts`, how many of its parts
are done (`{"done": 1, "total": 3}`, at most 40), or `null` when it has none; and
`doneAt`, when it was done (UTC, RFC 3339), or `null` when that is not known.

### An item that holds others

A `project` has no `steps`. It has `tasks`, the items in it, and `doneNotListed`,
how many done items it leaves out of them (`0` when none):

```json
{
  "kind": "project",
  "name": "The app counts right",
  "state": "in_progress",
  "waitsForPerson": false,
  "reason": null,
  "tasks": [
    {"slug": "acme-12", "name": "The count of open threads is right", "state": "in_progress", "canStart": false, "blockedBy": null, "waitsForPerson": false, "reason": null, "doneOn": null},
    {"slug": "acme-13", "name": "The count is fast", "state": "waiting", "canStart": false, "blockedBy": "The count of open threads is right", "waitsForPerson": false, "reason": null, "doneOn": null}
  ],
  "doneNotListed": 4
}
```

Each has `slug`, the name with which the reader is asked for it; `name` and
`state`, as above; `canStart`, whether nothing holds it back; `blockedBy`, what
does, in words, or `null`; `waitsForPerson` and `reason`, as above; and `doneOn`,
the day it was done (`YYYY-MM-DD`), or `null`. A `project` whose items are in
projects of their own may give each item's as `project`, `{"slug": ..., "name":
...}`, or `null` for one that is in none.

## Who reads what

- **The client** (`cli/go/aweb/cmd/aweb/task_reader.go`) reads `kind`, `name`,
  `state`, `waitsForPerson` and `reason`, and of the steps the name of the first
  one that is `in_progress`.
- **The app** reads the whole item. The fields are those of its `taskSystem` read
  (the pending contracts of `awebai/aweb-ui`, revisions 56, 71, 72 and 84), with
  two changes: `waiting` and `dropped` are states of their own (that read has
  `todo` for the first and no word for the second), and a `project` has a
  `state`, `waitsForPerson` and `reason`.

## An adapter

A Task system whose own command answers in another form gets an adapter: a small
program that calls it and prints the form of this page. It is the
organisation's, and is not in this repository. It must

1. give each status of its Task system one of the five states, and exit as
   "cannot tell" on a status that it does not know;
2. exit `44` only when its Task system said that there is no such item, and never
   because a call failed;
3. pass each failure on as a failure, with its reason on stderr;
4. turn the item's checklist, when it keeps one as text, into `steps`.

A reader in a few lines, for a Task system that is one JSON file:

```sh
#!/bin/sh
# acme-tasks show <item> --json
file=$HOME/acme/tasks.json
[ -r "$file" ] || { echo "cannot read $file" >&2; exit 1; }
item=$(jq -ce --arg item "$2" '.[$item] // empty' "$file") || {
  jq -e . "$file" >/dev/null || exit 1
  echo "no item $2" >&2
  exit 44
}
printf '%s\n' "$item"
```

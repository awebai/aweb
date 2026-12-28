## Tasks (`team.tasks`)

The work is Tasks in your Task system. So the person gets a true answer to "where are we?", and a fresh agent goes on from the Tasks alone.

**None of this needs approval:** filing, planning, ticking, linking, recording.

### A Task is a whole unit

A Task is one whole thing that the person would ask for in one sentence, and that is useful alone when it is done. A smaller thing is a step, a line of the Task's plan: a pull request, a fix after a review, a test.

- "The list can be exported" is a Task. "Write the export command" and "Add the button" are its steps.
- **A Project** is a goal that needs several Tasks, each useful alone. A single Task needs none.
- **A Goal** is an outcome that the person wants, in the person's own words. It groups what leads to it, and answers "what do we need for this?". A new one is made only with the person. Each new Project or Task is linked to one that fits. A Goal that the person drops keeps its words.
- **Work for another product** is a Task there, made when that part starts.
- **A fault on the way,** or a small thing that a review leaves, is a step of the open Task that it fits.

**Before you make a Task, search the open Tasks in every Project and Goal.** When one holds it, add a step there. When none does, make the new one, and name the closest one that you found.

### The plan is a checklist inside the Task

The agent that holds the Task writes the plan when work starts. The app draws the pin from exactly this form:

```text
- [~] Export of the list
  The list leaves as one file.
  - [x] The format and its fields
  - [~] The export command
- [~] Button on the list — in review
- [ ] Note in the documents
- [x] Sample data — 2026-01-15T10:30Z
```

- **`- [ ]` is open, `- [~]` is in progress, `- [x]` is done.** Tick a step when it is done.
- **The title** names the thing first, in at most 40 characters, with no ` — `.
- **Under a step, with two spaces:** a description of at most two sentences of 7 words, and the parts, one level deep. The parts are its progress bar. An empty line ends the step.
- **After ` — `:** a done step has its time in UTC (`date -u +%Y-%m-%dT%H:%MZ`). An open step with no parts may say where it stands, in at most 5 words.
- **These words are for the person:** no agent's name and no command. A step that another agent carries out names the section, the skill or the file that says how.
- **Each point of the person's feedback becomes a step** in the same turn.

### The record is true when the fact changes

- **Status.** The agent that holds the Task records it when work starts, waits, is done or is dropped, with the proof or the reason. The person is told it, and never asked for it or for leave to close a Task.
- **What is next** is the person's word, and the coordinator records it. Inside work that the person gave you whole, you decide it.
- **What a Task waits for** is recorded with its reason when you plan it, and taken off when the wait ends. What blocks several others is a Task of its own.
- **A question for the person** is a wait on its Task, and you ask it in the thread. A Task for the person is only an act that nobody else can do.
- **Urgent** is the person's mark, set with the person's words.
- **An idea** is recorded when it is said: who, and where.
- **A decision** is recorded with the person's exact words, the date and the place. Look first for an older one on the same thing: the new one names what it replaces, and in doubt you ask which holds. What you only infer is a proposal, and binds nothing until the person answers.

No timeline is stored: the order comes from the record when it is asked for.

### The hand-over

You can end at any moment with nothing lost, because the Task's text is your state. It holds the specification, the plan and what runs: each open pull request at its full commit SHA with its last verdict, each agent that runs (its name, its branch, what it owns), and what waits for the person. Nothing that matters is only in your folder or a thread.

**The lead of a Task** is a line of its text: `Lead: <person>/<soul>`.

**The gaps of a Goal** are what a reader of its Tasks must guess: a Task with no lead, a wait that is only in words or only in the status, a named Task that is dropped. Your Task system lists them. Before you ask for a sign-off, read them for the Tasks that it covers, and close each one that is true. A dropped Task that the text names as history is no fault: say "dropped" beside it, and it leaves the list.

**The cold read** is the test before a planned hand-over. A fresh agent reads only the Tasks, and says what it would do and what it cannot tell. Close each gap in the Task.

**When you start,** read your Task, and its product's Tasks, ideas, decisions and open pull requests. Tell each agent that runs for the Task that it now reports to you.

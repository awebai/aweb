# Page patterns

What each page of the aweb app holds, top to bottom, in every state and width. Build each
piece from `components.md`; write each text from `words.md`. `{x}` is a value; `N` is a number.

Check: **[shot]** each pattern in ready, loading, empty and error, at 1440, 767 and 390 px.
**[QA]** the rest: anatomy, texts, who sees what, keys.

## The frame

| Region | Where | Width (wide) | What it holds |
|---|---|---|---|
| Sidebar | Left, full height, `--sidebar` fill, a seam at its right | 300 px | The organization, the pages, the agents, the pages the user added, the foot. |
| Page | Centre | The rest | The header bar, then one column: 780 px max for the page of one thing, 980 px for Home, Automations, Organization, You and a page the user added. Padding 22 28 96 (wide column: 26 36 96). The 96 px at the bottom clears the dock. |
| Side panel | Right of the page, an agent's page only | 360 px | Threads, Info, tabs the user added. |
| Sheet | Over the page, from the right, full height, border at its left, bb's large shadow | min(520 px, 100%) | Long text, a fact, the aweb agent's conversation. One at a time. |
| Dock | Bottom right, 20 px from both edges | Its content | "Needs you" and "Talk to aweb agent". Under sheets, dialogs and menus. |

Widths are bb's (`components.md`, "Widths"). There is no other breakpoint.

| Region | Wide (≥ 768 px) | Compact (≤ 767 px) | Touch (compact and a coarse pointer) |
|---|---|---|---|
| Sidebar | Always there | A drawer from the left, min(86vw, 360 px), over the page. The menu button in the header bar or "Show the agents" opens it. Tab stays inside it. Choosing a row closes it. | Rows 40 px |
| Page | As above | Padding 18 14 96. Column names hidden. Facts at the right of two-line rows hidden. | Controls 36 px, icons 20 px, text one step up |
| Side panel | Beside the page when there is room; over the page when there is not (bb's secondary panel) | A shelf (bb's compact shelf). Closed when the page opens. | |
| Sheet | As above | Full width | |
| Menus, pickers, the list of everything, dialogs | Over the page | Bottom drawers: full width, 72% high at most, top corners 12 px | |
| Row acts ("…") | On hover or keyboard focus | On a long press | |
| Dock | As above | As above; feedback sits above it | |

## Shared shapes

### The header bar

One bar on every page: 48 px, padding 0 18, a seam under it.

- **Left:** in compact, the menu button (opens the sidebar). Then where the page is: the
  path of its parents, each a link, "›" between them; or, on Automations and Organization,
  their tabs. In compact the path shows only the nearest parent.
- **Right:** the page's own acts, as outline buttons. On every Organization page, when
  something waits: the button "N changes wait for your yes ›" (tooltip "The aweb agent shows
  them, one at a time. They are on Home too."); a member's reads "1 request waits for Mira ›".
- **Never** the page's own name. The name is in the title, once.

An agent's page and New agent are threads: their header bar is the thread header (see "An
agent"). The web dashboard and first run have a header bar with no seam.

### The page top

In this order, each part only where the table says:

1. **Kind line:** 12 px. The kind in muted medium, " · ", then whose, in subtle: "Soul ·
   Platform". Never "team" after a team's name.
2. **Title:** `--text-title` (18 px, semibold). The (i) beside it, where the page has one:
   a light tooltip that says what the page is. It opens on hover and when Tab reaches it.
3. **Description:** muted, one line on a list page (12 px), one line and a half at most on
   the page of one thing (13 px). 16 px under it.
4. **Request line** with its pills (below).
5. **Tabs** or the **view switch**: 28 px under the pills.

| Page | Kind line | Title | (i) | Description | Request line | Tabs |
|---|---|---|---|---|---|---|
| Home | — | "Home" | — | The summary line | — | — |
| Automations, Runs | — | "Automations", "Runs" | Yes | Yes | Yes | In the header bar |
| An automation | — | Its label | — | Its line | Yes | — |
| Organization: Teams, Souls, Capabilities, Machines | — | The tab's name | Yes | Yes | Yes | In the header bar; Teams has the view switch |
| A team | "Team" or "Team · You aren’t a member" | Its name | — | Its long description | Yes | Six |
| Admins | "Team" | "Admins" | — | "They look after {organization}" | Yes | — |
| History of changes | — | "History of changes" | — | — | Yes | — |
| A soul, a capability | "Soul · {owner}", "Capability · {owner}" | Its name | — | Its long description | Yes | Four, three |
| A machine | — | The machine icon, then its name | — | Its note ("This computer"), or none | Yes | — |
| You | — | "You" | — | Your name and, when it holds, the "Validated" badge | — | — |
| A page the user added | — | Its label | — | — | — | — |
| The web dashboard | — | "aweb" | — | — | — | — |

`{owner}` is "Organization-wide" or the team's name.

### The request line

Under the title of every Organization page and of Automations (`components.md`, "Request
line"; `behaviour.md`, "The request line").

- One raised bar, radius 12: a message icon; the scope chip (text, not a button; the page's
  scope, 30% of the bar at most); the field, one line, no border, placeholder "Tell aweb
  agent what to change, or ask it something", not focused when the page opens; "Threads"
  (message icon and the word) once the aweb agent has a thread here; the round send button,
  disabled while the field is empty.
- Under it, up to five pills (bb's `Pill`), 6 px apart. A pill's label is short; it sends the
  whole sentence. What you type on a team's page, "add Mira", is sent as "Add a person to
  {team}".
- 28 px from the pills to the first thing below; 20 px to a filter.
- Compact: "Threads" shows its icon only; the chip takes 34% at most; the first and third
  pills show (the second when it is the last).

### Sections and the pieces of a list

- **Section:** title upper case, 12 px, semibold, `--foreground`, letter spacing 0.07em; the
  count after it in subtle; a hairline under it. Margin 26 0 6. A line under the title, where
  the page has one: 12 px, subtle. One look everywhere: on pages, in the sidebar, in the side
  panel, in the palette. A section that closes has a chevron before its title.
- **Group in a section:** the team's name as a link, 13 px, semibold, sentence case, the
  count after it. Indent 14 px (compact 8 px).
- **Column names:** once, on top of a list with several columns. 24 px, 12 px, subtle. The
  names match the cells of the rows under them. Hidden in compact.
- **Filter row:** 28 px, placeholder "Filter…", no icon, no box. Every page with a list has
  one, after the page top (20 px under the pills) and before the facts. Typing hides the
  facts. "/" goes to it; letters typed on a list go to it.
- **Show all:** a list shows its first rows, then a line "Show all N" (12 px). Where new rows
  arrived after you looked: "Show N new", at the right of the section title or the filter.
  New rows never push in under a reader.
- **Line of facts:** a 12 px subtle label over a 13 px value. Cells 124 px min, side by side,
  wrapping. A cell with long text opens the sheet. Never a label beside its value.
- **Long text:** a section title, then drawn markdown with no box, cut at 13.5 em with a fade,
  then "Show all" (12 px, muted). Enter or a click opens the sheet.

### Row acts

- A row's "…" menu shows on hover or keyboard focus, in a reserved place. Its tooltip is
  "Acts on this {agent | automation}". Each item is a command, with its key.
- Buttons that a row exists for always show: "Answer", "Yes", "No", "More", "Restart",
  "Choose model", "Run again", "Accept", "Decline", "Take back". Outline, 28 px.
- Enter is the row's one primary act. Right opens. Space stops or starts, turns on or off.
  Delete retires or removes (confirm in place, below).

### The six row shapes

Rows are `components.md`'s "Row, one line" (28 px) and "Row, two lines" (46 px min). A
column that the page's scope settles is left out: no soul column on a soul's page, no machine
column on a machine's page, no owner column under a person.

**Agent row.** One line: the state dot; the name; columns Soul, Owner (only when it is not
you: "Ben", "No person", "Not known", "Couldn't check"), Machine (the machine icon and its
name, or "Hosted"). No harness mark. Right: "…" (Open, Switch to terminal view, Stop agent or
Start agent, Restart agent, Choose model, New agent under this one, Retire agent). Enter
opens the agent; Space stops or starts; Delete retires.
*Two-line form*, on Home only: line 2 is the agent's own words (its question, its last
update, its failure). The fact at the right is the soul over "{machine} · {age}", 130 px.
*Tree form*, in the sidebar only: see "Sidebar and the agent tree".

**Automation row.** Two lines: the dot; the label (medium); line 2, what it does. Columns When
(170 px), Soul (215 px), Owner (110 px), Last run (165 px, right). Right: "…" (Open, Run now,
Turn off or Turn on, Remove). The dot is the state of its agent: needs you, working, failed;
idle (a ring) when on and quiet; stopped (a ring) when off, and the row dims. Last run reads
"18 min ago · Needs you" (ink, semibold), "Today 12:48 · Done", "Failed" (`--destructive`),
"No run yet", "Off", or "Since 3 Nov" for an always-on one. Enter opens; Space turns on or
off; Delete removes. A team's automation: Space and Delete are requests.

**Person row.** One line: a chevron column (12 px) when the person has agents here; the
name; "You" (12 px, subtle) on your own row; the "Validated" badge when it holds. Right
(130 px): "N agents" or "No agents". Right opens the row into agent rows (indented 26 px, no
owner column), 8 then "Show all N"; a click on the chevron does the same. Enter, or a click on
the row, opens the person's page (`scope.md`, "In the product, with no reference screen";
your own row opens You). Delete asks to remove the person
from this team (a request; never on your own row).

**Soul or capability row.** Two lines: the name (medium); line 2, its short description.
One fact at the right. A soul: "4 agents running", "1 agent running", "None running". A
capability: "Every agent", "All but 1 soul", "5 souls", "1 soul", "Only the aweb agent", "No
soul yet". Enter or Right opens it.

**Team row.** Two lines: the name (medium); line 2, its people: "You, Ben and Tomas"; more
than four: "A, B, C and N more". One fact at the right: "12 agents · 11 souls · 2
automations", or "No agent · 6 souls · no automation". Enter or Right opens the team.

**Machine row.** One line, column names Machine | State | Owner | Agents. The machine icon,
the name, its note in 12 px subtle ("This computer"); state ("On", "Offline since 19:40",
"No answer since 21:05"); owner ("You", "Ben", "aweb.ai, rented"; 130 px); "N agents" or "No
agents" (68 px, right). Enter or Right opens it.

### States

Each piece owns its states and fails alone (`components.md`, "States").

| State | What shows |
|---|---|
| Ready | The pattern. |
| Loading | After 200 ms, a skeleton in the final shape: 8 px grey bars for section titles (72 px) and rows (one- or two-line), the column names drawn, boxes filled with `--surface-selected`. After 8 s, the line "This is slow. Still loading." in the top margin. |
| Empty | One line of muted text, with a full stop. Each page gives its own. |
| Error | One row: "The {what} didn't load." and an outline "Retry". Retry gives the feedback "Loaded again". |
| Filter finds nothing | "Nothing found." Where the page has a request line: "No {noun} matches “{text}”." and the button "Ask aweb agent to make one". |
| Unknown value | A dash. Never 0 and never "idle". Zero is said in words: "No agents". |

A count counts what the person sees: the same thing has the same count on every screen.

## Sidebar and the agent tree

**Answers:** where are my agents and pages, and which one needs me?

- **Head:** the organization's name (semibold) and a chevron-down. Tooltip "Switch
  organization". It opens the organization switcher.
- **"Go to or run…":** a 28 px row with a border, the search icon, subtle text, the hint
  "Ctrl K". It opens the list of everything.
- **Pages:** rows of 28 px, a muted icon each: Home (with the count of what needs you, ink,
  semibold, only above 0), Automations, Organization. A page's row is selected on it and on
  its children (a team, a soul, a machine… select Organization).
- **"AGENTS N":** a section that closes; its chevron shows on hover or when closed; a "+"
  button "New agent". Then the tree.
- **"PAGES N":** only when the user added pages. A section that closes, a "+" "New page".
  Rows with the file icon, 6 at most, then "Show all N".
- **Foot:** fixed under the list: an outline "New agent" with a plus, the full width; a gear,
  tooltip "Settings: tell the aweb agent what to change" (it opens the aweb agent's thread
  "Settings"). Both 28 px.
- Sections keep their open or closed state between visits.

**Tree row** (`components.md`, "Agent row (tree)"): a two-line row, 46 px min, no hairline.
The chevron column (16 px, always there; it turns 90° when open), the state dot, then line 1
the name (13 px) and line 2 the harness mark and the soul (12 px subtle), and " · {owner}"
when it is not you. Indent 18 px a level. A collapsed parent: its dot is the group's state,
and at the right the count of agents under it (text-xs, subtle, tabular; ink semibold when
one under it needs you; tooltip "N agents under it. N need you."). Lines of related work:
1 px hairline, curves. A parent shows 8 children, then "Show all N". Row tooltip "{name} ·
{soul} · {harness} · {state}". "…" on hover or focus.

**Who sees what:** the agents of your teams, and the agents you own. Admin and member alike.

**States:** loading, tree-row skeletons; error, "The agents didn't load." and "Retry"; empty,
"No agents.". Letters filter the tree: the typed text takes the place of the "AGENTS" title;
hits are flat rows with their path (24% at most), 50, then "Show all N"; none: "Nothing
found.".

**Compact:** the drawer (see "The frame"). Touch rows: two-line rows 46 px min, page rows 40.

**Keys:** Enter opens; Right opens a parent, then goes to its first child; Left closes, then
goes to the parent; Space stops or starts; Delete retires (one agent: confirm in place; a
parent with agents under it: bb's `ConfirmDeleteDialog`, "Retire these N agents?", with "1 is
not in your teams." where that holds); letters filter; Alt Down and Alt Up move between
agents; Alt 1 to Alt 9 open the user's pages. Commands: "Hide / Show the agents in the
sidebar", "Hide / Show the pages in the sidebar", "Switch organization", "Settings", "New
agent", "Show / Hide the agents" (compact).

## Home

**Answers:** what needs me now, what waits for my yes, what is working, what is broken?

- **Header bar:** right, the filled "New agent".
- **Page top:** title "Home". Description: the summary line, muted: "N agents work · N need
  you · N problems · N changes wait for your yes". "N need you" is ink, semibold. A part at
  zero is left out; with no agent working the line starts "No agent works". Singular: "1
  agent works", "1 needs you", "1 problem", "1 change waits for your yes".
- **Filter row.**
- **"NEEDS YOU N"**, always there; "Show N new" at its right when a question arrived. Empty:
  "Nothing needs you."
- **"WAITS FOR YOUR YES N"**: admins, and anyone a request is addressed to.
- **"YOU ASKED N"**, **"WORKING NOW N"**, **"PROBLEMS N"**: only when they hold a row.
- Each section shows 4 rows, then "Show all N".

**Rows:**
- Needs you: the agent row, two-line; line 2 the question; the button "Answer". Enter or
  "Answer" opens the question in place (the question shape, see "An agent"), under a head
  row: dot, name, harness mark, soul, age. Answered, the row dims and line 2 reads "You:
  {answer}".
- Waits for your yes: two-line. A message icon; "{Person} wants to {change}" or "You asked to
  {change}"; line 2 "Checked, and written in GitHub. Your yes puts it in use.", "It waits for
  your yes." or "The check found a problem. {reason}". Buttons "Yes" (not on a problem), "No"
  (only on a person's request, never on a written change), "More" (tooltip "Who asked, in
  their words, and what the check said"). Right: when (96 px).
- You asked: two-line, dim. A message icon; the request; line 2 "Waits for {person}'s yes" or
  "Waits for {admins} to apply it".
- Working now: the agent row, two-line; line 2 its last short update.
- Problems: the agent row, two-line; line 2 the failure, or "Lost. Its machine, {m}, is
  offline since 19:40."; "Choose model" (its model is gone) and "Restart". A failed
  automation: the automation's label, "The run of {time} failed. {reason}", "Run again",
  right "Automation".

**Who sees what:** "Waits for your yes" for admins and anyone a request names; a member sees
"You asked" for their own requests.

**States:** loading, three question shapes; error, "The agents didn't load."

**Compact:** "New agent" leaves the header bar (the sidebar foot has it). Facts at the right
hide; the buttons stay. Choice rows wrap; the description goes under the label.

**Keys:** Enter answers in place; Right opens the agent; 1 to 9 pick a choice; Esc on a
permission says no; Left closes the question. On a request row, Enter or Right opens "More".
Commands: "Show what is new", "Go to the next / previous agent that needs you", "Answer the
requests", "Apply the changes" (when written changes wait).

## An agent

**Answers:** what is this agent doing, what does it ask me, and how do I tell it something?

Built from bb's thread (`components.md`, "Thread and composer").

**Header bar (the thread header):** [compact: menu] · [the parent's name, "›"] · the state
dot · the name (semibold) · the soul (12 px, subtle) · [" · {owner}" when not you] · " · "
the state: "Working", "Idle", "Stopped", "Failed", "Lost. {m} is offline.", "Unknown. {m}
doesn't answer."; or, when the open thread is not the question, the button "Needs you ›";
then " · Works in a terminal" for an agent that works in a terminal. Right: "Threads N" (list
icon; not while the panel shows Threads, nor in the terminal view), outline "Terminal"
("Thread" in the terminal view; none on a hosted agent), "…", the panel button (tooltip "Show
side panel" / "Hide side panel").

**A thread:** bb's thread. Its title is bb's thread title, with "Resolve", or "Make active
again" when resolved (none on the question's thread). Agent messages have a time column
(12 px subtle); yours sit at the right on `--surface-selected`. A message from outside starts
"From {sender}", then a word for its signature (open: see Drift, row 42). A resolved thread
ends with a line between hairlines: "Resolved by you. This line of work is done." ("by the
agent" when it did). A failure is one row: the failed dot, the failure ("It stopped. The log
file was not there."), ["Choose model"], "Restart".

**The composer** (bb's follow-up composer): the harness mark, the model ("Claude Fable 5.2"),
the send button. Placeholder, first that holds: "The thread is loading." / "The thread didn't
load. Retry first." / "Its machine, {m}, is offline." / "Its machine, {m}, doesn't answer." /
"Or type your answer" / "Say what to do instead" / "Send a message. It makes the thread active
again." / "Send a message. It starts the agent." / "Start a new topic" / "Send a message".
Foot, 12 px subtle: the folder ("northwind/app"); the machine icon and the machine, or
"Hosted"; at the right, a shield and "Asks before a push". A new thread: title "New thread",
the field 96 px tall.

**A question** (`components.md`, "Question"; `claude-code-input.md`): a box with a border,
radius 12, `--surface-recessed`. The line: dot, "Needs you", age. The question (medium); a
command in a mono box. Numbered choices: number, label, a muted line. Then "{N} Something
else…" (it becomes a field, "Type your answer"), "? Ask for more context" (it adds a block
"More context"), and "Send" with the hint "Enter", disabled until a choice is armed. A
permission's choices: "Yes", "Yes, and don't ask again for {command}", "No" with "Tell me
what to do instead.". What led to it is the last message above.

**The terminal view:** bb's terminal view. A question docks at its foot (recessed, no
border). The input line is disabled with "Its machine is offline." or "Its machine doesn't
answer.". An agent that works in a terminal opens in it; its threads are in the side panel.

**A hosted agent:** "Hosted" in place of the machine (foot, Home, Info). No "Terminal"
button, no "Switch to terminal view". Alt Enter gives "Hosted: no terminal".

**The side panel:** a header with tabs "Threads", "Info", then the user's tabs; five fit,
the rest go behind "More N" (picker "Tabs…"); an X, "Hide side panel".
- Threads: a filter row, ["Show N new"], a "+" "New thread". "ACTIVE N": two-line rows: a
  lead mark (the needs-you dot, a 5 px unread dot, a check when resolved, the working dot),
  the title (medium), line 2 the last message, the time at the right; 12, then "Show all N".
  "RESOLVED N", a section that closes; open, 8 rows with muted titles. Empty: "No active
  thread. The agent resolved them all."
- Info: a line of facts. Soul; Capabilities (opens the sheet "Capabilities"); Runs on (mark,
  harness · model); Machine ("home", or "Hosted"); Team ("Platform. It talks to Platform's
  agents."); Since; Started by; Owner ("Ana (you)"; "Couldn't check" and "Retry"; "No person"
  and "Be its owner"; "{team} chose you").
- A tab the user added: empty, "Nothing here yet."

**States:** lost or unknown: the composer is disabled; Stop and Start give "Can't reach its
machine". Stopped: sending starts it. No owner: Start gives "It has no owner". Loading: the
thread skeleton. Error: "The thread didn't load."

**Compact:** the panel is the shelf, closed. The parent's name, the soul and the state words
hide (the dot stays). Messages drop the time column. "Asks before a push" hides.

**Keys:** Enter in the composer sends. Esc goes to the question, then to the sidebar. Right in
the question goes to Threads. 1 to 9 pick a choice; Esc on a permission says no. Alt Enter:
the terminal view. Alt Right and Alt Left move through the panel's tabs. Commands: "Switch to
terminal view / Switch to threads", "Stop agent / Start agent", "Restart agent", "Retire
agent" (Delete), "Choose model", "New thread", "Show the threads", "Show / Hide side panel",
"Resolve this thread / Make this thread active again", "New agent under: {agent}", "Be the
owner of {agent}", "Check the owner again", "Show what is new".

## New agent

**Answers:** what should a new agent do, as which soul, in which team?

A thread that has not started (decision 25). You stay on it when it starts.

- **Header bar:** [the parent: "It starts under {parent}"] · the name: "New agent" in muted
  medium until you type, then the first 8 words of the task. Then "Soul" (12 px subtle) and
  its picker button (harness mark, soul, chevron; tooltip "It follows what you type. Choose
  another soul.", "From what you typed. Choose another soul." or "You chose it. Choose
  another soul."). Then "Team" and its picker when several of your teams take the soul;
  otherwise the team's name (tooltip "Only {team} has this soul, of your teams…"). Under a
  parent there is no team.
- **Body:** an empty thread.
- **Composer:** the field 96 px tall, placeholder "What does this agent do?". In its bar: the
  button "Options" (tooltip "Model, effort and machine") and send (tooltip "Start the
  agent"). Foot: the machine icon and the chosen machine. No "Asks before a push".
- **Options** (a picker, "Options…"): rows "Model", "Effort", "Machine", each with its
  choice; each opens its own picker. Model ("Models…"): "Claude Fable 5.2" ("The soul’s
  default"), others, an unavailable one dim ("Not available"). Effort ("Effort…"): "Low" ("It
  thinks less, and answers sooner"), "Medium", "High" ("It thinks more, and takes longer").
  Machine ("Machines…"): "falcon" ("This computer"), "home", "Hosted" ("No machine, and no
  terminal view"); Hosted is never chosen by itself. Soul ("Souls…"): your teams' souls, with
  their short lines. Team ("Teams…"): "{team}" with "N people". A check marks the choice.

**States:** empty: the default soul and team. Typed: the soul and the team follow 450 ms
after you stop. No team: "You can't start agents in {organization} yet." (ink) and the row
"Ask to start agents here ›"; no composer. No place: "It runs only on {m}. {why}. Start it
when {m} is back." or "No machine can run it now.". Under a parent on another person's
machine: "It would run where {parent} runs: on {m}, {owner}'s machine. You can't start an
agent there." and the row "Start it on its own ›". Started: feedback "Agent started"; the
page becomes the agent's page. A picker owns its own loading and error.

**Compact:** as an agent's page. The header bar wraps.

**Keys:** Enter starts. Esc or Left goes back. Commands: "Choose its team", "Choose where it
runs".

## Automations (and Runs)

**Answers:** what starts agents by itself, and what did each run do?

- **Header bar:** the tabs "Automations N" and "Runs".
- **Page top:** "Automations", (i) "An automation starts an agent by itself. On a schedule, or
  when something happens.", description "Schedules and triggers that start agents". Runs:
  "Runs", description "Each time an automation started an agent". Request line on both: chip
  "Automations", pills "New automation", "What is an automation?".
- **Filter row**, with "Show N new" for a new automation.
- **Automations tab:** groups by owner: "YOU N", then "TEAM {name} N" for each of your teams.
  Column names once, under the first group's title. Automation rows, 8 a group, then "Show
  all N". In a group: failed, needs you, on, off.
- **Runs tab:** column names Automation (34%) | When (22%) | Took (14%) | Result (right). Run
  rows, 14, then "Show all N" (thousands separators).

**Run row:** one line: the dot of its agent's state (a finished run: the idle ring); the
label; when; took; the result: "Done", "Running", "Needs you", "Stopped", "Lost", a failure
("The log file wasn't there."), or after a retire "Done. Agent retired.", "Stopped. Agent
retired.", "Failed. Agent retired.", "Answered. Agent retired.", "Not answered. Agent
retired.". Enter opens the agent's thread.

**Who sees what:** the automations of your teams, and yours.

**States:** empty "No automation yet." / "No runs yet."; filter, "No automation matches
“{text}”." and "Ask aweb agent to make one" / "Nothing found."; loading, two-line rows per
group; error "The automations didn't load." / "The runs didn't load."

**Compact:** columns hide; line 2 starts with the state and the soul: "Failed · {soul} ·
{what it does}". "Took" hides.

**Keys:** Alt Right and Alt Left switch tabs. On a row: Enter or Right opens; Space turns on
or off; Delete removes (yours: confirm in place; a team's: a request). Commands: "New
automation", "Run automation now: {automation}", "Turn on / Turn off this automation", "Show
what is new".

## An automation

**Answers:** when does it run, as which soul, where, and what did its runs do?

- **Header bar:** path "Automations". Right: "Run now" (not on an always-on one), "Turn off"
  or "Turn on", "Remove".
- **Page top:** title, its label. Description, its line. Request line: chip, the label; pills
  "Change the owner of {label}" (a team's only), "What is an automation?".
- [When its machine is away: "It can't run now: vega is offline since 19:40. It runs when vega
  is back."]
- **The statement** (decision 15): three parts side by side (1fr 1.5fr 1fr), no lines. Each a
  12 px muted label over a `text-base` value. "When": "On a new support message". "Soul": the
  soul, and its short line under it; it opens the soul. "Where": the machine icon and its name,
  and "Your machine", "Ben’s machine" or ", rented"; it opens the machine.
- A 12 px muted line: "You · On", or "Team Platform · Owner: Tomas · On".
- **Filter row.**
- **"INSTRUCTIONS":** long text; the sheet "Instructions".
- **"RUNS N":** run rows with no label column; 10, then "Show all N".

**Who sees what:** yours act at once ("Automation turned off"); a team's "Turn off" and
"Remove" are requests to the aweb agent.

**States:** no runs: "No runs yet.". Off: the button reads "Turn on"; the line ends "Off".
"Run now" on an always-on one: "It is always on"; its machine away: "{m} is offline".
Loading: the statement and rows as skeletons. Error: "The automation didn't load."

**Compact:** the statement is one column.

**Keys:** Tab reaches the statement's parts (Enter or Right opens) and the instructions (Enter:
the sheet). Esc or Left goes back to Automations. Commands: "Run automation now: {label}",
"Turn on / Turn off this automation", "Remove this automation", "Change the owner of
{label}".

## Organization: Teams (Overview, List)

The four tabs share one frame. **Header bar:** tabs "Teams N", "Souls N", "Capabilities N",
"Machines N" (compact: their own line, scrolling sideways); right, the waits button. Teams
counts every team for an admin and your teams for a member; Souls and Capabilities count what
your teams see; Machines counts yours and those that run for your teams. Alt Right and Alt
Left change tab; "/" goes to the filter.

**Answers:** which teams are there, who is in each, and what does each have?

- **Page top:** "Teams", (i) "A team is a set of agents that talk only to each other. A team
  sets which souls and capabilities its agents can have: the organization’s, or its own. You
  can start agents in the teams you are a member of.", description "Trust boundaries for
  agents". Pills: "New team", "Add a person", "How do teams work?", "Can an agent be in two
  teams?", and for admins "What do admins do?".
- **View switch** (bb's `ToggleGroup`): "Overview" | "List". It keeps the choice.
- **Filter row.**
- **Overview:** two columns: the root (210 to 270 px) and the teams (520 px max), 96 px apart.
  The root box (radius 8, border): "Organization" (muted), the name (semibold), a line of
  facts: Address ("northwind.example"), People ("5 in 3 teams"; admins), Souls ("14 for every
  team", opens Souls), Capabilities ("13 for every team", opens Capabilities). It opens a sheet
  with the address and where the organization is written. Then a box per team (radius 8,
  border, 8 px apart): the name (semibold), at the right the team row's fact (12 px subtle),
  under it the people (5 names, then "and N more"). The first box is "Admins", "They look after
  {organization}", its people. One 1 px curve runs from the root to each box. Under the chart,
  for admins: "History of changes · 1 change not in use yet" or "History of changes · all in
  use".
- **List:** "TEAMS N": the same teams as the overview, in its order: Admins first, then team
  rows. In both views Admins is a team like any other: everyone sees it, and N counts it. Then, for admins, the row "History of changes".

**Who sees what:** an admin sees every team and History of changes. A member sees their
teams and Admins (with its people), and no People fact.

**States:** in no team: the root and the Admins box; the list holds only Admins ("TEAMS 1"), then "To join a team,
say: Ask to join, and its name.". Filter: "No team matches “{text}”." and "Ask aweb agent to
make one". Loading: boxes filled with `--surface-selected`, or two-line rows. Error: "The
teams didn't load."

**Compact:** the overview is one column, 14 px between boxes; boxes are indented 30 px; one
line runs down the left from the root, with 12 px rounded elbows. The box's fact goes under
its name.

**Keys:** Enter or Right opens a box or a row. Tab moves between the switch, the pills and the
list. Commands: "Show the teams as a list / as an overview", "New team", "Add a person",
"Change who looks after {organization}", "Apply changes by themselves" (admins).

## Organization: Souls

**Answers:** which souls can my agents start from, and whose are they?

- **Page top:** "Souls", (i) "Souls let you specialize agents. Each soul gives its agents their
  own behaviour and their own context, through its instructions and its capabilities. A team’s
  souls are for its own agents. The organization’s are for every team.", description
  "Templates for agent specialization". Pills: "New soul", "Change a soul" (sends "Change what
  a soul can do"), "What is a soul?".
- **Filter row.**
- **"TEAMS N"**, line "Souls per team": a group per team that has souls of its own, soul rows.
- **"ORGANIZATION N"**, line "Organization-wide souls": soul rows.
- Each group: 8 rows, then "Show all N".

**States:** "None of your teams has a soul of its own." / "No soul yet."; filter "No soul
matches “{text}”."; loading, the two sections; error "The souls didn't load."

**Compact:** the fact at the right stays (it is the only one). Keys: Enter or Right opens.
Command: "New soul".

## Organization: Capabilities

**Answers:** what can agents do, and which souls give it?

- **Page top:** "Capabilities", (i) "A capability is something an agent can do, such as
  messaging or code review. A soul says which capabilities its agents have. A team’s
  capabilities are for its own agents. The organization’s are for every team.", description
  "Skills and tools for agents". Pills: "New capability", "What is a capability?".
- **Filter row.** **"TEAMS N"**, line "Capabilities per team". **"ORGANIZATION N"**, line
  "Organization-wide capabilities". Capability rows: those given by default first, then by
  the number of souls.

**States:** "None of your teams has a capability of its own." / "No capability yet."; filter
"No capability matches “{text}”."; error "The capabilities didn't load."

**Compact, keys:** as Souls. Command: "New capability".

## Organization: Machines

**Answers:** where do agents run, and what do we rent?

- **Page top:** "Machines", (i) "A machine is a computer where agents run. Each machine is a
  person’s. A team’s automations run on a machine of one of its people. What you rent from
  aweb.ai is under the machines.", description "Computers where agents run". Pills: "New
  machine", "Change what you host" (admins), "What do I rent?".
- **Filter row.**
- **"MACHINES N"**: machine rows, with their column names.
- **"RENTED FROM AWEB.AI N"** and **"YOU HOST N"**: two-line rows: line 1 what ("Ids of people
  and agents", "Mail and chat", "Keys of the teams"), line 2 who does it ("aweb.ai keeps
  them", "aweb.ai carries them", "aweb.ai holds them. It signs when a change is applied").
  Enter opens the sheet.

**States:** "No machine yet."; filter "No machine matches “{text}”."; error "The machines
didn't load."

**Compact:** the Owner column hides. **Keys:** Enter or Right opens a machine; Enter on a
hosting row opens the sheet. Commands: "New machine", "Change what you host".

## A team

**Answers:** who is in this team, and what do its agents have and run?

- **Header bar:** path "Organization › Teams"; right, the waits button.
- **Page top:** kind "Team" or "Team · You aren’t a member"; the name; its long description.
  Pills, a member: "Add a person to {team}", "New automation", "Who do its agents talk to?";
  not a member: "Ask to join {team}", "Who do its agents talk to?".
- **Tabs:** People N · Automations N · Souls N · Capabilities N · Machines N · Repositories N.
- **Filter row**, then the tab's sections.
  - People: "PEOPLE N", line "Who can start agents in {team}, and the agents each one
    started". Column names Person | Running agents. Person rows. Then "AUTOMATIONS", line "The
    agents that no person started": one row, "The team’s automations", that opens into agent
    rows with their Owner column.
  - Automations: "AUTOMATIONS N", line "Schedules and triggers that start agents in {team}".
    Automation rows.
  - Souls: "{TEAM} N", line "Souls of {team}. Only its agents can have them"; "ORGANIZATION
    N", line "Organization-wide souls that {team} offers".
  - Capabilities: "{TEAM} N", line "Capabilities of {team}. Only its souls use them";
    "ORGANIZATION N", line "Organization-wide capabilities that its agents have".
  - Machines: "MACHINES N", line "Where {team}’s agents run" (with none: ". Its automations
    run on a machine of one of its people"). Machine rows.
  - Repositories: "WORKS IN N", line "The repositories its agents work in": one-line rows,
    the name and "N souls", each opens a sheet. "SOURCE", line "Where {team}’s own souls and
    capabilities are written".

**States:** empty "Nobody yet.", "No automation yet.", "None of its own yet.", "None yet.";
filter "Nothing found."; loading, each tab's sections with their column names; error "The
team didn't load."

**Compact:** column names hide; a person's count reads "N agents"; sub-rows lose the soul.

**Keys:** Alt Right and Alt Left change tab. On a person: Enter opens their page, Right opens
the row into their agents, Left closes it, Delete asks to remove them from this team. On an agent under a person: Enter
opens, Space stops or starts, Left goes to the person. Commands: "Add a person to {team}",
"Ask to join {team}", "Remove: {person}", "Change the owner of {thing}".

## Admins

**Answers:** who looks after the organization?

- **Header bar:** path "Organization › Teams"; right, the waits button.
- **Page top:** kind "Team"; "Admins"; description "They look after {organization}". Chip
  "Admins"; pills "Change who looks after {organization}", "What do admins do?".
- **Filter row.** **"PEOPLE N"**: person rows with no chevron and no count. Your row opens You.

Everyone sees Admins and its people. **States:** filter "Nothing found."; loading, rows;
error "The team didn't load." **Compact:** as a team. **Keys:** Esc or Left goes back to
Teams. Command: "Change who looks after {organization}".

## History of changes

**Answers:** what changed in the organization, and is it in use? Admins only.

- **Header bar:** path "Organization › Teams"; right, the waits button.
- **Page top:** "History of changes". Chip "History of changes"; pills "Apply the changes"
  (when changes wait to be applied), "Apply changes by themselves" or "Stop applying changes by
  themselves", "What do admins do?".
- **Filter row.**
- **Facts:** "Now", "1 change not in use yet" or "All in use"; "Written in", "northwind/aweb on
  GitHub" (its sheet names the files and the commit).
- **The list**, a hairline on top: two-line rows: what ("Add Tomas to Product"); line 2 "Mira
  asked · pull request 41 · Today 09:12"; at the right "Not in use yet", "In use" (the row
  dims), "The check found a problem", "Waits for your yes", "Waits for {person}'s yes". Enter
  opens a sheet with the numbered steps, or the requests.

**States:** "No change yet."; "Nothing found."; error "The changes didn't load."
**Keys:** Enter opens the sheet; Esc or Left goes back to Teams. Commands: "Apply the
changes", "Apply changes by themselves / Stop applying changes by themselves".

## A soul

**Answers:** what is this soul, what can its agents do, and who runs it?

The tabs follow version 67 until a later version of the reference screens is agreed (`reference-screens.md`).

- **Header bar:** path "Organization › Souls"; right, outline "New agent" (when one of your
  teams has the soul; it starts New agent with this soul).
- **Page top:** kind "Soul · Organization-wide" or "Soul · {team}"; the name; the long
  description. Pills "Change capabilities" (sends "Change what {soul} can do"), "What is a
  soul?".
- **Tabs:** Capabilities N · Instructions · Running agents N · About. Capabilities opens first.
  - Capabilities: filter row; capability rows whose fact at the right is why it has it, over
    where it is from: "Given by default", "This soul", "Built in", "Left out by this soul";
    "From the aweb package", "From northwind/aweb", "From aweb". A left-out row dims.
  - Instructions: long text "INSTRUCTIONS", line "Specific to this soul" (sheet "{Soul}:
    instructions"); long text "COMPOSED", line "What an agent gets: these instructions, and its
    6 capabilities" (sheet "{Soul}: instructions and capabilities").
  - Running agents: filter row; agent rows; 12, then "Show all N".
  - About: "HOW IT RUNS", line "What its agents start with": facts Runs on, Model, Works in.
    "TEAMS N", line "Your teams that can start it": team rows, fact "4 agents running".
    "KNOWLEDGE N", line "What its agents read before they start, and where they keep what they
    learn": two-line rows, fact "Reads and writes" or "Reads". "SOURCE", line "Where its
    instructions are written": fact Repository.

**States:** not in your teams: the Teams row reads "You can't start it. You aren't in
{team}." with "Ask to join"; "No team offers it yet."; "No agents."; "Nothing found.".
Loading: each tab's sections. Error: "The soul didn't load."

**Compact:** the why moves into line 2. **Keys:** Alt Right and Alt Left change tab; Enter or
Right opens a row. Commands: "Change what {soul} can do", "New agent".

## A capability

**Answers:** what does it add to an agent, who has it, and where does it come from?

- **Header bar:** path "Organization › Capabilities".
- **Page top:** kind "Capability · Organization-wide" or "Capability · {team}"; the name; the
  long description. Pills "Give to every agent" or "Take from every agent" (an organization's
  capability that is not built in), "What is a capability?".
- **Tabs:** Contents · Souls N · About.
  - Contents: long text "INSTRUCTIONS". "SKILLS N": one-line rows, the skill's name and its
    path in mono ("skills/{name}/SKILL.md"); each opens the sheet "{skill}: SKILL.md". Empty:
    "It ships no skills."
  - Souls: filter row; soul rows; empty "No soul has it yet.". Then "SOULS THAT LEAVE IT OUT
    N".
  - About: "WHO HAS IT": one row, its text and a chevron to Souls ("Agents of 3 souls:
    Developer, Effort lead and Maintainer", "Every agent, by default. 1 soul leaves it out:
    {soul}", "Every agent. It is built in.", "The aweb agent", "No agent yet. No soul has
    it."). "NEEDS N": capability rows. "PROVIDES": facts "Skills N" and "Commands N", each over
    its chips (commands in mono); or "Instructions only. It has no skills and no commands.".
    "SOURCE": facts Comes from, Path, Version, Latest change.

**States:** loading per tab; error "The capability didn't load."
**Compact:** the skill path hides. **Keys:** Alt Right and Alt Left change tab. Commands:
"Give {capability} to every agent / Take {capability} from every agent".

## A machine

**Answers:** what runs on this machine, and whose is it?

- **Header bar:** path "Organization › Machines".
- **Page top:** the machine icon and its name; its note, or none. Pills "New machine", "What
  do I rent?".
- **Filter row.**
- **Facts:** "Person" (whose it is); "Added by" ("Ben, who signed for it once."); ["Runs for"
  ("Platform. Its automations run here.")]; ["Run by" ("aweb.ai. You rent it.")]; ["Prefers"
  ("Claude Code, Claude Fable 5.2"), on yours]; ["State"].
- **"RUNS HERE N":** automation rows, then agent rows; neither has a machine column.

**States:** "Nothing runs here now."; "Nothing found."; loading, facts and rows; error "The
machine didn't load."
**Keys:** Enter opens a row; Space stops or starts an agent. Esc or Left goes back to Machines.

## You

**Answers:** who am I here, and where are my organizations, machines and agents?

- **Header bar:** right, the filled "New agent".
- **Page top:** "You"; description, your name and the "Validated" badge when it holds.
- **Filter row.**
- **Facts:** "Your id", "One id, wherever you work. It is yours, not a company's. aweb.ai keeps
  it."; "GitHub", "Signed in. It decides which organizations you can read, and change.".
- **"INVITATIONS N"** (when any): one-line rows: the organization; "Dana invites you, to work
  with Research"; "Accept", "Decline".
- **"ORGANIZATIONS N":** one-line rows: the name; "N agents" or "No agents"; a check on the
  current one.
- **"MACHINES N":** machine rows.
- **"AGENTS N":** agent rows. An agent of another organization shows the organization's name
  in place of its machine. 8, then "Show all N".
- **"YOU ALLOWED N"** (when any): one-line rows: what; "{who} · {when}"; "Take back" with the
  hint "Delete".

**States:** "No agents."; "Nothing found."; error "The agents didn't load." Each section loads
and fails alone.
**Compact:** "New agent" leaves the header bar.
**Keys:** an invitation: Enter accepts, Delete declines. An organization: Enter switches to it.
An agent: Enter, Space, Delete as on every agent row. A row you allowed: Delete takes it back
(a request). Esc or Left goes to Home. Commands: "Accept / Decline the invitation to
{organization}", "Take back: {what you allowed}", "Go to you".

## First run (onboarding)

**Answers:** which souls do I start with, and what does the first agent do?

- **Frame:** no sidebar, no dock. A header bar with no seam: right, the button "Go to or run…"
  with the hint "Ctrl K".
- **Column:** 560 px max, padding 48 24. Steps (12 px, 14 px apart): "1 Souls", "2 First
  agent"; the current step ink medium, a done step muted.
- **The aweb agent's conversation**, in the page: its message ("I read this folder. It's the
  code of northwind/app. Agents can run on this computer. I'd start with 4 souls: Developer,
  Code reviewer, Maintainer and Knowledge keeper."), then a question: "Do I start with these
  4?": "Yes, these 4" ("You can ask me for more later."), "Fewer" ("Developer and Code
  reviewer only."), "Something else…", "? Ask for more context", "Send".
- Step 2: "Your agents are ready. One test fails on main, and one pull request is open." Then
  "What does the first agent do?": "Fix the failing billing test" ("A Developer starts
  now."), "Review pull request 412" ("A Code reviewer starts now.").
- **While it works:** "Reading the folder · step 1 of 2 · N s" and a 2 px bar that never fakes
  a percentage.

**States:** a soul it doesn't know: "I don't know a soul named {name}. I have these: {souls}.
Name the ones you want. Or take the 4 I named." At the end the organization opens on the first
agent; feedback "Your agents are ready".
**Compact:** the list of everything is a bottom drawer.
**Keys:** 1 to 9 and Enter choose. Ctrl K offers "Show all keys" and the three themes only. Any
other command's key gives "Finish the setup first".

## The web dashboard

**Answers:** who am I, which organizations can I open, and how do I get the app?

- **Frame:** no sidebar, no dock. A header bar with no seam: right, when signed in, your name
  and "Sign out". One column, 780 px.
- **Page top:** "aweb".
- **Signed out:** "Run a team of AI agents that work together." (ink); "First you get an id.
  It is yours, not a company's."; a list with a border: "Sign in with aweb" ("aweb.ai keeps
  your id") ›, "Use an id from your own domain" ("You keep it") ›.
- **Signed in:** the fact "Your id"; "INVITATIONS N" (as on You); "ORGANIZATIONS N": rows,
  the name, "You look after it", "N agents", ›. Then a list with a hairline on top: "New
  organization ›", "Get the desktop app" ("For this computer") ›; after it, "Downloaded. Open it
  and sign in".

**States:** empty "No organization yet. Make one, or accept an invitation."; loading, rows;
error "The organizations didn't load." / "The invitations didn't load."
**Keys:** Enter opens a row. Alt Shift Down and Alt Shift Up do nothing here.

## A page the user added

**Answers:** whatever the person asked it to show.

- **Header bar:** right, outline "Comment" and "Change this page".
- **Page top:** its label.
- **Filter row**, then the list: one-line rows in the columns the page asked for (the first
  34%); 14, then "Show all N". A row that is an agent opens it.

**States:** "Nothing here yet."; "Nothing found."; loading, rows; error "The page didn't
load."
**Compact:** the first column takes 50%. **Keys:** Alt 1 to Alt 9 open the user's pages in the
sidebar's order. Commands: "Change this page", "Comment on this page" (requests with no final
yes).

## Over a page

Each one opens over the page and gives focus back where it was. In compact, the list of
everything, all keys, the switcher, pickers, row menus and dialogs are bottom drawers.

**The list of everything (Ctrl K):** bb's palette. Width min(640 px, 100% − 32 px), 64 px from
the top, radius 12; the field 44 px, placeholder "Go to or run…". Groups, in this order:
"NEEDS YOU" (4), "COMMANDS" (those that apply here), "PAGES" (4), "AGENTS" (6),
"AUTOMATIONS", "SOULS", "TEAMS", "MACHINES" (none until you type). A cut group ends in "Show
all N". A row: [dot] the title, a 12 px subtle line, the group at the right while you type,
the key at the right. Typed: starts-with first, 50, then "Show all N"; none: "Nothing found.".
Keys: Up, Down, Home, End, Page Up, Page Down, Enter runs; Esc clears, then closes; Ctrl K
closes. It opens at once, with no motion.

**All keys (?):** the palette's shape, placeholder "Keys…". A 132 px key column, then the
label. Order: the global keys, then "Alt 1 … Alt 9" "Go to {page}", then the keys of every
list (`keys.md`), then the digits ("1 Choose: {choice}"). A key that doesn't apply here is
dim. Choosing a row runs it.

**Organization switcher:** a picker, placeholder "Organizations…". Rows: the name, "N agents"
or "No agents", a check on the current one; then "New organization"; then "You" ("Ana").
Feedback "Organization switched"; with one organization, Alt Shift Down gives "No other
organization".

**Pickers:** filter as you type; the first row selected; a row is a label, a 12 px line, a
check on the choice. An unavailable row is dim and skipped. Placeholders: "Souls…",
"Teams…", "Models…", "Effort…", "Machines…", "Options…", "Tabs…".

**Row menu:** bb's dropdown menu. Placeholder "{name}…". Each item a command with its key.
The agent's and the automation's items are in "The six row shapes". Retire and Remove are ink,
like every item: red comes only on the confirm.

**Sheet:** header 48 px: the title and an X (tooltip "Close (Esc)"). Body padding 16 20, drawn
markdown or plain text. Titles: "{Soul}: instructions", "{Soul}: instructions and
capabilities", "Instructions", "Capabilities", "{skill}: SKILL.md", or the fact's or change's
name. Esc closes. Ctrl K and ? open over it; Alt J, Alt arrows and Alt digits close it and act.

**The aweb agent's conversation:** in the sheet. Header: "aweb agent", or "aweb agent ›" and
the thread's title; "Threads N" when it has more than one; the X. Messages with no time
column. While it works: "Reading your organization…" and a bar; send becomes Stop ("Stopped.
I changed nothing."). Its questions use the question shape. Every change ends with a summary
and "Yes" / "No" ("I change nothing."). Pills (bb's `Pill`, in a row that wraps): an empty
thread, "How do threads work?", "Why is an agent lost?", "N changes wait for your yes"; the
thread "Settings", "Change the theme", "New page", "New panel", "New command". Placeholders
"Ask, or say what you want changed", "Or type your answer", "Say what you want to change in
the app". Its list of threads: rows, the title and "Waits for your answer"; 8, then "Show all
N". Keys: Alt J opens it; Esc closes; digits choose. Commands: "Threads with the aweb agent",
"Stop the aweb agent's reply".

**Confirm in place:** one look. The row (or, for the page's own act, the header bar's acts)
is replaced in place by: the row's `--surface-selected` fill; one line in ink that names what
happens ("Retire this agent?", "Remove this automation and its 13 runs, with their threads? 1
agent still needs you. It stays."); the confirm button, bb's destructive button, with the verb
and the hint "Enter" ("Retire", "Remove"); a ghost "Cancel" with the hint "Esc". Enter
confirms. Esc, a click elsewhere, or scrolling it out of view cancels. Red is only on the
confirm button. Many items at once: bb's `ConfirmDeleteDialog` instead.

**Tooltips:** bb's tooltip, light: `--background`, a border, 13 px, padding 7 11, 420 px max.
Buttons and chips after 250 ms; rows and names after 600 ms, at the pointer. The (i) opens
under the title from its left edge. A tooltip names the key: "Close (Esc)". Never a native
`title`.

**Feedback:** bb's toast. Two to four words. 1.8 s. A repeat replaces the last. Read aloud
(`aria-live`). Words: "Agent started", "Agent stopped", "Agent restarted", "Agent retired",
"N agents retired", "Answer sent", "Run started", "Thread resolved", "Said yes", "Said no",
"Change in use", "Model changed", "Signed in", "Loaded again", "Joined {organization}",
"Invitation declined", "Organization switched", "Request sent", "Download started".

**Dock:** `components.md`, "Dock", and `behaviour.md`. Radius 12, a border, bb's medium
shadow, padding 3. "Needs you N" (the needs-you dot; only above 0; it goes to the next agent
that needs you), then "Talk to aweb agent" with the hint "Alt J" (and N when changes wait;
tooltip "N changes wait for your yes"). Hidden while the sheet covers its corner. Not drawn on
first run and on the web dashboard. Composers and the terminal leave 62 px under them for it.

## Drift in the reference screens

Where version 67 differs from these patterns, and each place where this page picked one pattern among several, is in `drift-v67.md`.

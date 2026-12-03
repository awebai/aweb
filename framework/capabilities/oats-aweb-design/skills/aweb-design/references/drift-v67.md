# Drift in the reference screens (version 67)

Where the reference screens differ from this system. A **design fault**: a decision, a bb value or this system settles it, and the screens are wrong. A **gap**: the screens disagreed with themselves and `pages.md` picked one pattern; your person confirms or changes the pick. Follow the system, not the screens, for both.

Lines are of version 67 (`reference-screens.md`). "Design fault": a decision (handoff §2,
"D") or a bb value or this system settles it; fix the screens. "Gap": this file picked one
pattern; the person confirms it.

| # | Where (page, line) | The screens show | The system says | Kind |
|---|---|---|---|---|
| 1 | All rows, L67 | `--row` 1.875 rem: 30 px | 28 px (`components.md`, Tokens: Row height) | design fault |
| 2 | Sidebar, tabs, buttons, pills; L130-137, L332, L370, L463, L503 | Page rows 34 px, "Go to or run…" 32, foot buttons 30, tabs 26, icon buttons 26, pills 26 | Rows and controls 28 px, tabs 24 px, bb's `Pill` (`components.md`) | design fault |
| 3 | Sidebar tree, L333, L402 | Agent rows 44 px min, 4 px apart | Two-line row, 46 px min (this file, Sidebar) | gap |
| 4 | Every page, L213-224, L293-302, L361 | Breakpoints at 620, 700, 760, 860 and 1180 px | One: 767 px (`components.md`, Widths) | design fault |
| 5 | Sidebar in compact, L294-302 | Overlay min(300 px, 88%), from 860 px | bb's drawer min(86vw, 360 px), from 767 px | design fault |
| 6 | Side panel, L293 | Goes over the page below 1180 px | bb's room rule; a shelf in compact (The frame) | gap |
| 7 | Radii, L25, L66, L102-137, L463, L538-550 | sm 5 px; rows and buttons 8; tabs 5; overview boxes 12 | sm 4, md 6 (rows, controls), lg 8 (boxes) (`components.md`; `bb.md` rule 6) | design fault |
| 8 | Shadows, L22-24, L37-39 | Own rgba values; a `--shadow-lift` | bb's shadows (`components.md`, Tokens) | design fault |
| 9 | `--input`, L21, L36, L60 | ink 24% / 28%, mixed in oklab | ink 29.5% / 32.6%, in oklch (`components.md`) | design fault |
| 10 | Text sizes, L67, L130-137, L495, L506 | 2xs 11, base 14, prose 14, buttons 12.5, header title 13.4, group title 14, statement 14 | 10, 12, 13, 15; title 18 (`components.md`, Tokens) | design fault |
| 11 | Custom theme, L367 | Literal colours #3b4261, #16161e outside the theme file | Values only in the theme file (`checks.md`) | design fault |
| 12 | Sidebar retire, L115, L1890 | A red-tinted row and a red "Retire" | Red only on the confirm button (Confirm in place; SKILL rule 10) | design fault |
| 13 | Row menus, L2665, L2674 | "Retire agent" and "Remove" in red | Menu items in ink (Row menu) | design fault |
| 14 | A run's agent, L2054 | The question "Retire this agent?" in red | The line in ink (Confirm in place) | design fault |
| 15 | Confirms, L1890, L2054, L2107, L2124 | Three looks: red box; neutral row with "Remove Enter"; red text with red outline | One look (Confirm in place; `components.md`) | design fault |
| 16 | Agent Info, L2557, L2577-2586 | 11 px upper-case labels beside values (open flag 8) | A line of facts (D11; `components.md`) | design fault |
| 17 | Machines hosting, L2289 | "Ids of people and agents \| aweb.ai keeps them" | Two-line rows (Organization: Machines) | design fault |
| 18 | Overview root, L545, L2231, L2241 | 96 px label \| value lines | A line of facts (D11) | design fault |
| 19 | Capability Provides, L524, L2341 | A 96 px label left of the chips | Label over value (D11) | design fault |
| 20 | Icons, L994-1002 | Hand-drawn paths (home, search, machine, page, folder, shield, branch, stop); placeholder harness marks | Lucide only (D49); confirm the Lucide name of each, and the real harness marks | design fault |
| 21 | A machine's title, L2509; switcher | No machine icon | The icon before every machine name (D48) | design fault |
| 22 | New agent, L2419, L2687 | The button shows the mark and the model; the list has no title | "Options" (D28; New agent) | design fault |
| 23 | History, L1969, L2486 | "History" in title and chip | "History of changes" (D9; `words.md`) | design fault |
| 24 | Feedback, L1177, L2825, L2907 | "Read the question first. Then change your text, or choose.", "It can't start: it has no owner. In Info, choose Be its owner.", "Downloading aweb for this computer", "Prototype can't run it" | Two to four words: "Choose an answer first", "It has no owner", "Download started" (`words.md`) | design fault |
| 25 | Feedback, L280 | An ink pill at left 320, bottom 24 | bb's toast (`components.md`, Feedback) | design fault |
| 26 | Soul, automation, user page, web dashboard, sidebar | No loading and no error state | Each piece owns its states (SKILL rule 15) | design fault |
| 27 | Section titles, L325, L327, L342, L2069 | 12 px semibold on pages; 11 px medium subtle in the sidebar, palette, Info, "RESOLVED"; "ACTIVE" 12 px | One section look (`components.md`, Section) | design fault |
| 28 | Thread title, L342 | 11 px upper case ("PUSH THE SESSION LOCK FIX") | bb's thread header (`components.md`) | design fault |
| 29 | Web dashboard, L2601 | The dock shows | Not drawn: no organization, no aweb agent (`behaviour.md`, The dock) | design fault |
| 30 | Counts, L2232; L1231 vs L1917 | In no team: "Souls 0" vs "Souls 14 for every team", "Capabilities 5" vs "13"; Worst: "AGENTS 59" vs "60 agents" | One count for one thing (States) | design fault |
| 31 | Kind lines, L2310, L2365 | "Soul · Platform team", "Capability · Security team" | "Soul · Platform" (`words.md`, team; `components.md`, Page top) | design fault |
| 32 | Soul's capabilities, `.why2` | "Organization default" | "Given by default" (`words.md`) | design fault |
| 33 | The (i), L460 | 460 px wide, padding 9 12 | 420 px (`components.md`, Tooltip) | design fault |
| 34 | Teams, L2228 | The view switch drawn as tabs | bb's `ToggleGroup` (`components.md`) | design fault |
| 35 | Sidebar, `renderSide` | "PAGES" above "AGENTS" | Agents, then pages (`scope.md`) | design fault |
| 36 | A machine, L2519; You | "You allowed" on the machine only | On You (`scope.md`) | design fault |
| 37 | Alt J, on a page with a request line | Goes to the request line first | Opens the sheet (`keys.md`) | design fault |
| 38 | Organization, Worst | The tab "Budgets" | Left out (`scope.md`) | design fault |
| 39 | A machine, L2510 | The fact "Person / Team" | A machine is a person's; a team's machine is phase 2 (`scope.md`) | refuted (proof QA): with phase 2 off the seed gives every machine a person, and no case draws "Team" |
| 40 | Teams, no person | "No person yet. Until {org} has one…" | Left out (`scope.md`) | refuted (proof QA): no case of the reference screens draws this text; the branch exists in code only |
| 41 | A team's People, L2451 | "—" for a person with no agents | A dash means unknown; zero is "No agents" (States) | design fault |
| 42 | A thread, from outside | "From {sender} · Verified" / "Not verified. Nothing proves who sent it." | "verified" is in the "Never" column of `words.md`; the word for a signed message is open | gap |
| 43 | Headers, L2009, L2094, L2124, L2255, L2526, L2540 | Three header patterns; a thing's name three times (header, title, chip) | One header bar with no name, one page top (Shared shapes) | gap |
| 44 | Request line, L1986 | The chip repeats the title | Kept: the chip names the scope (Request line) | gap |
| 45 | An agent, New agent | Name in the header, no page top | Kept: they are bb's thread, with its header | gap |
| 46 | Header acts, `waitBtn` | The waits button on the tabs, a team, Admins, History; not on a soul, capability, machine | On every Organization page (The header bar) | gap |
| 47 | Automation rows, L2097, L2108, L2156, L2458, L2472 | Three shapes: list (When, Soul, Last run), team tab (When, Soul, Owner), machine (one line, "Soul: …") | One: When, Soul, Owner, Last run (Automation row) | gap |
| 48 | Automation dot, L118-125 | Solid subtle grey for "on" | The idle ring (Automation row) | gap |
| 49 | Agent rows, L2323, L2451, L2514, L2534 | Five shapes with different columns and marks | One: Soul, Owner, Machine; scope columns left out (Agent row) | gap |
| 50 | A team's People, L2458 | Column names "Person \| Soul \| Running agents"; person rows have no soul | "Person \| Running agents": the names match the cells (Sections: Column names) | gap |
| 51 | Teams List, L2297 | Three facts at the right, no column names | One fact, "12 agents · 11 souls · 2 automations" (Team row) | refuted (proof QA): the List already shows one fact, as the system says |
| 52 | Teams List, L2297 | "YOUR TEAMS": an admin's list leaves out teams the overview shows; Admins last | The same teams as the overview, "TEAMS N", Admins first (D7) | gap |
| 53 | Admins, L2491-2498 | No kind line, no description; a fact "Does: Looks after northwind" | Kind "Team", description "They look after {organization}", no fact | gap |
| 54 | Runs, History, `pageTip` | Runs has a description and no (i); History has neither | Runs: (i) text open; History: no description (`words.md`: propose) | gap |
| 55 | Filters, L2489; machine, You, Admins | Filter before facts on History; no filter row on a machine, You, Admins, Home | A filter row on every list page, before the facts | gap |
| 56 | Empty lines | "Nothing found", "No agent yet. No soul has it", "Every agent. It is built in" with no full stop | Every empty line ends with a full stop | gap |
| 57 | Home, L2014 | "0 need you · 0 problems" | A part at zero is left out; "No agent works" | gap |
| 58 | Sheets, L263, L487 | Sheet 520 px, the aweb agent's 440 px | One sheet, min(520 px, 100%) | gap |
| 59 | The aweb agent's questions | No "Something else"; typing answers | The one question shape | refuted (proof QA): the aweb agent's choices do have "Something else" and "Ask for more context"; a free-text question takes the answer directly |
| 60 | The aweb agent's pills | Equal widths; Settings in a 2x2 grid | bb's `Pill`, a row that wraps | gap |
| 61 | Retire a parent, L1890 | "Retire these N agents?" in place | bb's `ConfirmDeleteDialog` (`components.md`: many items) | gap |
| 62 | Home, You | "New agent" in the header bar too (open flag 2) | Kept on Home and You; left out in compact | gap |
| 63 | Code only, L1963, L2097, L2458, L2587-2593 | "Permanent agents" tab, `permMark`, "Owned by", Board and Mail tabs, unreachable | Never drawn (D13, D16) | not a screen fault (proof QA): dead code, no case draws it |

## Found by the design QA's proof read (2 Dec 2026)

A fresh `aweb-design-qa` read version 67 against this system (in the pull request that made
version 2). It confirmed the rows above except where they say "refuted", and found these.
All are design faults of the screens.

| # | Where | The screens show | The system says |
|---|---|---|---|
| 64 | A team's page, the request line | A draft typed on one team moves to the next team's page and is sent with the new team in its summary | `behaviour.md`, The request line: a request keeps the page's scope; a draft does not follow you to another page |
| 65 | Any field | Alt 1 navigates while the caret is in a field | `keys.md`, rule 3: only Esc, Enter in a composer and Ctrl K act while typing |
| 66 | Worst, 9 added pages | Alt 1 to 3 open Home, Automations, Organization; Alt 4 opens the first added page; the last three added pages have no digit | `keys.md`: Alt 1 … Alt 9 are the user's added pages |
| 67 | New agent, Options | Ctrl K finds no "Options"; the picker is an unnamed dialog and its rows are text, not acts | Rule 8; `checks.md`: names and roles |
| 68 | Ctrl K | Mod Shift P does not open the list of everything | `components.md`, Commands and keys in bb |
| 69 | 390 px, touch | Rows 34 px, buttons 26 px, icons 14 px; a long press opens the row instead of its menu | `components.md`, Widths: touch rows 40, controls 36, icons 20; row acts on a long press |
| 70 | Ctrl K at 767 and 390 px | The bottom drawer floats above the bottom edge | bb's bottom drawer |
| 71 | You, New agent, Home | One failed read empties the whole page; a picker offers choices in Error; skeletons show at once | Rule 15: each piece fails alone; skeletons after 200 ms |
| 72 | Web dashboard, signed out | Ctrl K offers New agent and opens an organization's page | `pages.md`, The web dashboard |
| 73 | Worst case | 39 automations (8 off), tree depth 2 and 14 children at most, terminal output of 10 lines | `checks.md`, the worst-case data set |
| 74 | Dark theme | Failure colour, recessed and selected fills, and the readback grey are not bb's | `components.md`, Tokens |
| 75 | Sidebar, Worst | The six-row limit of "Pages" counts the three built-in pages | `pages.md`, Sidebar |

## Found by the proof design (2 Dec 2026)

A fresh `aweb-ux-expert` designed a new page on a copy of version 67, and its two design QAs
found these in the screens around it. All are design faults.

| # | Where | The screens show | The system says |
|---|---|---|---|
| 76 | Every state dot | The unknown state is a square | `words.md`, Agent state: a dash |
| 77 | Compact, touch | Touch sizes and the bottom drawer are undone by later CSS rules | `components.md`, Widths |
| 78 | Home, a member | Admins' requests show as "wait for your yes" | `pages.md`, Home: a member sees "You asked" |
| 79 | Any page as it loads | The focus goes to the request line | Rule 14: nothing takes the focus by itself |
| 80 | Request line, "Threads" | Drafts and threads are shared by every page | `behaviour.md`, The request line: a draft and a thread belong to their page |
| 81 | Request line | Send is square | bb's composer: Send is round |
| 82 | Dark theme | `--destructive` is bb's `--destructive-text` | `components.md`, Tokens |
| 83 | An empty field | Hover takes the focus from it | `keys.md`, rule 3: a hover moves no focus |
| 84 | A team, an agent under a person | Left leaves the page | `pages.md`, A team, Keys: Left goes to the person |
| 85 | A team, People | The count includes an agent whose owner "Couldn't check" | `words.md`: "could not check" is its own answer, never a person's |


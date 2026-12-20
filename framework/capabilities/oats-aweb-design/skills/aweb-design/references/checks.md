# How a UI change is checked

For the build lead of the aweb app, and for every reviewer of a UI change. It says who checks
what, on which data, and what a verdict must carry.

## Principles

1. **Nobody checks their own work.** The builder never runs the check that judges it. Each
   check is a fresh agent, for each version, on another model family than the author's,
   with a verdict bound to one commit.
2. **A machine checks what a machine can.** Every rule of this design system says how it is
   checked: by a lint or a test in CI, or by the design QA. An agent's judgement is kept for
   what no test can see. A rule with no check is not a rule.
3. **A verdict carries its evidence:** what was run, on which data, on which commit, with
   screenshots. "ALIGNED" with no Checked list is not a review.
4. **A finding is a broken rule, not a taste.** It names the rule (file and number).
5. **One worst-case data set.** The mock data the app is built on is the data every check
   runs on (below).

## The checks of one UI change

| Check | Who | What |
|---|---|---|
| Mechanical rules | CI, on every push | The lints and tests marked **[lint]**, **[test]**, **[shot]** and **[a11y]** in this system (table below). Screenshots of each page pattern on the worst-case data, compared with the last accepted ones. A dependency audit and a secret scan. |
| Built screens | `aweb-design-qa`, fresh, at the head | Runs the app the change touches (the desktop app; the web app or the mobile app when the change reaches them) on the worst-case data. Keyboard only, then pointer only. Widths 1440, 767 and 390 px; touch at 390 px. Light, dark and one custom theme. Against every section of this system. |
| Design | `aweb-ux-expert` | The design verdict: the built screen is the designed one. It reads the design QA's verdict and says, for each finding, a fault in the build or a gap in the system. |
| Code quality | `code-reviewer`, fresh, at the head | As for any change. Its brief says: the app is a clone of bb's UI, so bb's own conventions (the app repository's `AGENTS.md`) hold; design and security have their own reviewers; the lints below are the app's own and are not to be weakened. |
| Security | `aweb-security-reviewer`, fresh, at the head | By the app's threat model (the `aweb-ui-threat-model` skill). |
| Direction | the pull request's maintainer | A green light at the head, once the four verdicts above are on the PR. |

Order: CI green first; then the design QA; then the design verdict, code review and security review, in any order, each at the same head. A new
head needs new verdicts, except where a reviewer says the change since its head can't touch
what it checked (and says why).

**Heavy runs** (a full screenshot run, a mobile simulator) go to CI or a build host. Never to
a person's laptop.

## The worst-case data set

The build effort writes it as files; this system names what it holds. The app runs on it in
development, the screenshot tests run on it, and the design QA runs on it.

- 60 agents in 10 teams, nested four levels; one parent with 20 children.
- Long names: an agent name of 48 characters, a soul label of 40, a team name of 32, an
  organization name of 40. Names in another script (Japanese, Arabic) and with emoji.
- 37 automations, 12 of them off, runs with every outcome.
- Every agent state at least twice: needs you, working, idle, stopped, failed, lost, unknown.
- A thread with a full screen of text, a long code block, a table in markdown, and a
  terminal agent with 2,000 lines of output.
- 9 pages the user added, and a panel tab the user added.
- An organization with no team for you; an empty organization; a first run.
- An error from every read: each piece of each page can be put in its error state.
- No real person, address or message. Names are made up. No key, token or id that works
  anywhere.

## Each rule and its check

The marks in `SKILL.md` and the references say which check holds a rule:
**[lint]** a lint rule in CI; **[test]** a test in CI on the worst-case data; **[shot]** a
screenshot compared with the last accepted one; **[a11y]** an accessibility check in CI;
**[QA]** the design QA's walk.

| Rule | Check | How |
|---|---|---|
| Every colour, radius, font and shadow is a theme token | [lint] | No literal colour (hex, rgb, oklch, named), radius, font family or shadow in a component's style or class. Only the theme file has values. |
| Black and white: red only for a failure | [lint] [shot] [QA] | The only hue tokens are `--destructive` and what a user's theme sets. |
| Sizes come from the scale | [lint] [shot] | Text sizes, row and control heights only from the tokens in `components.md`. |
| Icons are Lucide's | [lint] | Icons are imported only from the icon set bb uses. No inline SVG icon in a component. |
| No native title on a button | [lint] | A tooltip is the design system's tooltip. |
| Every act is a registered command | [lint] [test] | No act in a bare click or key handler; each button, menu item and row act names a command id; a test walks each page and finds every act in the registry. |
| Every command has a key, shown from the command | [test] | No hardcoded key label. (Most commands have no key yet: the test lists them and fails when a new one is added without a key.) |
| Keyboard only reaches every act | [test] [QA] | A test walks each page pattern with keys only. |
| Focus is visible, and never lands on a control that sends | [a11y] [test] | |
| Contrast, names, roles | [a11y] | An automated accessibility check on each page pattern, in light and dark. |
| Words | [lint] [QA] | Screen text never holds a word from the "Never" column of `words.md`. |
| Nothing moves under a reader | [test] [QA] | New data never switches the page, the tab or the selected row. |
| Each piece owns its states | [shot] [QA] | Each page pattern has screenshots in ready, loading, empty and error. |
| Widths | [shot] [QA] | Screenshots at 1440, 767 and 390 px. |
| Themes | [shot] [QA] | Screenshots in bb light, bb dark and one custom theme. |
| Everything else in this system | [QA] | The design QA's walk, section by section. |

## What to keep from bb

bb has its own lint plugin and QA directory. Read them before you write aweb's own, and keep
what serves the table above. What they hold, at the commit this system read, is in
`components.md`, "bb's lint and QA".

## A verdict

Each reviewer reports in one message, on the pull request:

- The verdict: `ALIGNED at <commit>` or `RETURN at <commit>` (security: `PASS` or `FAIL`).
- Each finding: the rule (file and number), where (page, width, theme, data), what was seen,
  with a screenshot for a screen.
- Checked: one line per section of this system (or of the threat model), saying how it was
  checked. A verdict with no Checked list is not a review.
- What was run: the commands, the data set's version, the browser or simulator and its
  version.

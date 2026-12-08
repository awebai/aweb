---
name: aweb-design
description: >-
  The aweb design system: the rules, page patterns, components, words, keys and commands
  of Agent Web (aweb), and how a UI change is checked. Use before you design, build or
  review a screen, a row, a dialog, a command or a key of the aweb app or the aweb bb
  extension; when a developer asks how a screen should look or behave; when you check a
  prototype or a built screen; and before you write text that a person or an agent will
  read.
---

# The aweb design system

Version 2. Two agents who follow it, and never saw the reference screens, draw the same
screen. Where this system doesn't settle something, say so to your person: don't invent.

## What you design

**The aweb app**, our own. The desktop app is the main interface; the web app and the mobile
app are the same app in bb's compact and touch forms. It looks like bb (its tokens, sizes
and components), it is moldable like bb, driven by commands and keys, and quiet.

**The bb extension:** aweb inside bb. We own no look there. It wears the user's bb theme and
uses bb's components and sizes, nothing of ours: read `references/bb.md`, "The bb extension".
The rules, words, commands and keys below apply to both.

## The rules

Each rule names its check (`references/checks.md`): **[lint]**, **[test]**, **[shot]**
(screenshot), **[a11y]**, **[QA]** (the design QA's walk).

1. **Simple.** Show what the person needs, nothing else. [QA]
2. **One question per page:** what does the person need to see here? [QA]
3. **One design in every case.** An organization with one team shows that it has one team.
   No simpler design for one team, one person or one machine. [QA]
4. **A person sees what their teams give them.** No switch for scope. Each thing is shown
   once, by its owner, with a label that says whose it is. [QA]
5. **Curious people ask.** The aweb agent is one step away: the dock at the bottom right,
   and the request line on Organization and Automations pages. What a page is sits behind
   an (i). [shot] [QA]
6. **"New X" and every change to the organization is a request** to the aweb agent, with a
   summary and a yes. New agent is its own page. [test] [QA]
7. **Little text.** A word only when the screen fails without it. Nothing on a screen says
   that something is hidden. [lint] [QA]
8. **Commands first, clicks too.** Every act is a registered command, in the list of
   everything (Ctrl K), and works with the pointer too. Every command has a key; the commands
   still without one are listed in `commands.md`, and a new command never joins them.
   [lint] [test] [QA]
9. **Worst case first.** Design and check with the worst-case data set. [shot] [QA]
10. **Black and white.** Status is ink and grey. Red is for a failure, and nothing else. No
    brand colour. Every colour, radius, font and size is a theme token. [lint] [shot] [QA]
11. **Labels, not ids.** "Code reviewer", not "code-reviewer". [test] [QA]
12. **No decoration.** Lucide icons only, none invented. No box in a box, no table of label
    and value. Long text opens in the sheet at the right. [lint] [QA]
13. **Nothing moves under a reader.** New data never switches the page, the tab or the row.
    Hover moves nothing. [test] [QA]
14. **Focus never lands on a control that sends or acts** unless the person put it there.
    [a11y] [test]
15. **Each piece owns its states and fails alone:** ready, loading (a skeleton in the final
    shape), empty (one line), error (one line and "Retry"). Unknown is a dash. [shot] [QA]

## Where the detail is

Load the reference before you touch its subject. Don't load them all.

| Before you… | Read |
|---|---|
| draw or build any page | `references/pages.md` (the page patterns, their states and compact forms) |
| choose a component, a size or a colour | `references/components.md` (bb's component for each piece, at one recorded commit, and the tokens) |
| write any text on a screen | `references/words.md` |
| add or change an act | `references/commands.md` and `references/keys.md` |
| decide if something belongs on a screen at all | `references/scope.md` |
| see what the system leaves open, for your person to decide | `references/open.md` |
| look at the reference screens | `references/reference-screens.md` (version 67, frozen), and `references/drift-v67.md` (where they differ from this system) |
| check a prototype or a build, or plan the app's CI | `references/checks.md` |
| design how a piece behaves (waiting, lists, the dock) | `references/behaviour.md` |
| design an answer to a question or a permission | `references/claude-code-input.md` |
| need the why of a key scheme | `references/omarchy.md` |
| write anything long | `references/voice.md` |

## The voice

Every text aweb writes: about 80% of the way to Simplified Technical English. The briefing
has the ten rules; `references/voice.md` has before and after. [QA]

## How to work

1. Show the worst case first, then calm, empty and error. Wide, then 767 and 390 px.
2. Walk it with the keyboard only, then with the pointer only.
3. Deliver a live prototype people can click.
4. For the bb extension: ask the bb lead "can bb do this?" before you show it.
5. End every design with what you left out, and every decision the system didn't make.

## Gotchas

These were each tried, and refused by the person who decides the design, in the reference screens' 67 versions:

- "workspace", "org", "Set-up", "aweb expert", "agent type", "answers for", "Org wide",
  "Platform team". See `words.md`.
- A green or any brand colour; "needs you" in a status colour. It is ink.
- A scope switch ("my teams / organization"); an organization-wide page for everyone.
- Owner icons; a table of label and value; a card grid; a box around long text; a floating
  box for the aweb agent; dark tooltips; explaining sentences on the page.
- The words "ephemeral" and "permanent" on a screen; anything of phase 2.
- The prototype bar at the top of the reference screens is not part of the design.
- bb's own palette key is Mod Shift P and its Mod K is thread search. aweb's Ctrl K is the
  list of everything (`components.md`, "Commands and keys in bb").

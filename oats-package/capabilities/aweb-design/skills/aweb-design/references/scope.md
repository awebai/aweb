# What the UI holds, and what it leaves out

The product is the spec of record's (https://oats.dsp.so/xrxv4RPq-aweb-product-spec). This
page is what its screens hold. What is built when is not a design question: it is in the
brief of each build.

Check: **[QA]** a screen that draws something from "Left out" is a finding (rule broken:
this page). **[test]** the phase 2 flag is off in every build, and no phase 2 command is in
the registry.

## The surfaces

- **The desktop app** is the main interface. The system describes it in full.
- **The web app** and **the mobile app** are the same app in bb's compact and touch forms
  (≤767 px, touch sizes, drawers: `components.md`, "Widths"). bb's mobile app is a native
  shell around the web app, so its screens are the compact form.
- **The web dashboard:** sign in, invitations, organizations, get the app.
- **The bb extension:** aweb inside bb, in the user's own theme (`bb.md`, "The bb extension").

## What the screens hold

| Piece | What the screens have |
|---|---|
| Pages in the sidebar | Home, Automations, Organization. Then the agents. Then the pages the user added. The foot: New agent, and a gear for Settings. |
| Home | Needs you (answer in place), Waits for your yes (admins), You asked, Working now, Problems. |
| An agent | Threads (default) or a terminal; the question with numbered choices; the side panel (Threads, Info, tabs the user added); a hosted agent (no terminal view). |
| New agent | A thread that has not started: header (name, Soul, Team), an empty thread, the composer with Options (Model, Effort, Machine). |
| Automations | Two tabs: Automations, Runs. An automation's page is one statement: When, Soul, Where. A run opens the agent's thread. |
| Organization | Four tabs: Teams (Overview first, then List), Souls, Capabilities, Machines. Then a team's page (six tabs), Admins, History of changes (admins), a soul's page, a capability's page, a machine's page. |
| You | Your id, invitations, organizations, machines, agents, what you allowed. |
| First run | The onboarding: a conversation with the aweb agent that ends with a working team. |
| The aweb agent | The dock at the bottom right; the request line under the title of each Organization page and of Automations; its conversation in a sheet at the right. |
| Over a page | The list of everything (Ctrl K), all keys (?), the organization switcher, pickers, a row's menu, the sheet at the right, confirm in place, tooltips, feedback. |
| Moldable UI | A page, a panel tab or a command the user asks the aweb agent for. It uses the same slots as ours. |
| Themes | bb light, bb dark, and any theme a person makes. |
| Who sees what | A person sees what their teams give them. An admin also sees every team in the overview, and History of changes. |

## Left out

Never draw these. If a design needs one, say so to your person.

- **The spec's phase 2:** sandboxes, secrets, a machine that belongs to a team, an
  automation pinned to a sandbox. The words "ephemeral" and "permanent".
- The sign-in itself and the download itself (the web dashboard links to them).
- A difference between the desktop app and the web app other than bb's compact form.
- Machines and automations of the Admins team.
- Making an always-on automation.
- Swapping a default capability for another on one soul.
- A request that rents a machine.
- A case for an organization with no person.
- An agent in two teams, on any screen.
- Who can host an agent, and what it costs.
- One soul with different capabilities in two teams.
- Budgets (the worst case of the reference screens has a user's tab "Budgets": it is a
  user's page, not ours).

## In the product, with no reference screen

Design these by this system, and show them to your person before anyone builds them.

- A page for another person (their teams and their agents; spec feature 14).
- When a message starts a new thread, and when it goes on in the last one.
- Keys for most commands (`commands.md`).
- Comments on a published page reaching the agent (spec feature 16).
- The terminal (the `aw` command line): it uses the same words and commands; its look is
  not in this system.

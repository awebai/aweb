# Commands

Every act is one named command in one registry. Every command is in the list of everything
(Ctrl K), with its key at the right when it has one. Menus, buttons, rows and keys only
call commands. The list below is the reference screens' registry (version 67): 71 commands.

Check: **[test]** every button, menu item and row act calls a registered command (a test
lists the acts on each page pattern and finds each in the registry). **[lint]** no act is a
bare click handler (see `checks.md`). **[QA]** opens Ctrl K on each page and checks that the
page's acts are there and named the same as on the screen.

## How a command is named

- Verb first, sentence case, no full stop: "Retire agent", "New team".
- It names its target when the target isn't obvious: "Retire agent: build-fixer",
  "Add a person to Platform".
- A command that changes the organization is a request to the aweb agent: running it opens
  the aweb agent's sheet with the request already sent. It needs a summary and a yes
  ("waits for your yes"), except "New page", "New panel", "New command" and "Change the
  theme", which act with no final yes. Your own automation's "Turn off" and "Remove" act at
  once; a team's are requests.
- "Key" below: — means no key yet. That is open (see `keys.md`).

## Go and look

| Command | Key | Where it applies |
|---|---|---|
| Go to or run… | Ctrl K | Everywhere |
| Show all keys | ? | Everywhere |
| Talk to aweb agent | Alt J | Everywhere |
| Go to the next / previous agent | Alt Down / Alt Up | Everywhere |
| Go to the next / previous agent that needs you | — | Everywhere |
| Go to the next / previous organization | Alt Shift Down / Alt Shift Up | Not in first run or the web dashboard |
| Switch organization | — | Everywhere |
| Go to the next / previous tab | Alt Right / Alt Left | A page with tabs |
| Go to you | — | Everywhere |
| Show what is new | — | Home, Automations, an agent, when something arrived since you looked |
| Show / Hide the agents | — | Narrow widths, where the sidebar covers the page |
| Hide / Show the agents in the sidebar | — | Everywhere |
| Hide / Show the pages in the sidebar | — | When the user added pages |
| Show the teams as a list / as an overview | — | Organization > Teams |
| Settings | — | Everywhere. Opens the aweb agent's thread "Settings". |
| Use the light / dark / custom theme | — | Everywhere |

## An agent

| Command | Key | Where it applies |
|---|---|---|
| New agent | — | Everywhere |
| New agent under: <agent> | — | A selected agent that is not an automation's run |
| Switch to terminal view / Switch to threads / Open in the terminal view | Alt Enter | A selected agent that is not hosted |
| Stop agent / Start agent | Space (on its row) | A selected agent |
| Restart agent | — | A selected agent |
| Retire agent | Delete | A selected agent; Enter confirms in place |
| Choose model | — | A selected agent |
| New thread | — | An agent with threads |
| Show the threads | — | An agent with threads |
| Resolve this thread / Make this thread active again | — | A thread |
| Show / Hide side panel | — | An agent's page |
| Be the owner of <agent> | — | An agent with no owner |
| Check the owner again | — | An agent whose owner could not be checked |
| Retry the <thing> | — | A piece that failed to load |

## New agent

| Command | Key | Where it applies |
|---|---|---|
| Choose its team | — | New agent, when several of your teams take the soul |
| Choose where it runs | — | New agent, when there is more than one machine |

## Automations

| Command | Key | Where it applies |
|---|---|---|
| New automation | — | Everywhere (a request) |
| Run automation now: <automation> | — | An automation's page |
| Turn on / Turn off this automation | Space (on its row) | An automation's page |
| Remove this automation | — | An automation's page |

## The organization (each one a request to the aweb agent)

| Command | Key | Where it applies |
|---|---|---|
| New organization | — | Everywhere |
| New team | — | Everywhere |
| New soul | — | Everywhere |
| New capability | — | Everywhere |
| New machine | — | Everywhere |
| Add a person / Add a person to <team> | — | Everywhere / a team's page |
| Remove: <person> | Delete (on the row) | A person's row in a team |
| Change who looks after <organization> | — | Everywhere |
| Ask to join <team> / Ask to start agents in <organization> | — | A team you aren't in |
| Ask to see the souls of <team> | — | A team whose souls you can't read |
| Change the owner of <thing> | — | A page of something with an owner |
| Change what <soul> can do | — | A soul's page |
| Give <capability> to every agent / Take <capability> from every agent | — | An organization's capability |
| Change what you host | — | Everywhere |
| Apply the changes | — | When changes wait to be applied (admins) |
| Apply changes by themselves / Stop applying changes by themselves | — | Admins |
| Answer the requests | — | When requests wait for you |
| Take back: <what you allowed> | — | You, on a row of what you allowed |
| Accept / Decline the invitation to <organization> | — | When an invitation waits |

## The moldable UI (each one a request with no final yes)

| Command | Key | Where it applies |
|---|---|---|
| New page | — | Everywhere |
| New panel | — | Everywhere |
| New command | — | Everywhere |
| Change this page | — | A page the user added |
| Comment on this page | — | A page the user added |

## The aweb agent

| Command | Key | Where it applies |
|---|---|---|
| Threads with the aweb agent | — | The aweb agent's sheet, with more than one thread |
| Stop the aweb agent's reply | — | While it answers |

## Phase 2

The reference screens keep the spec's phase 2 commands behind one flag, off: "Turn off sandboxes on
<machine>", "Limit what agents can reach". Never draw them.

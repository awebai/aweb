---
name: aweb-ui-threat-model
description: >-
  The threat model of the aweb app's UI (desktop, web and mobile, cloned from bb's UI):
  what is untrusted, what must never happen, and how each threat is checked. Use before you
  review a change to the aweb app for security, before the first commit of the clone of bb,
  when a change adds a dependency, a page or panel the user can add, a deep link, a bridge
  to the mobile app, or stores a secret, and when you write or update the app's security
  checks in CI.
---

# The aweb app's UI threat model

**Scope:** the desktop app in full (page content never reaches the system; secrets stored
on the machine), and the web app. The mobile app's bridge and deep links have a short
section of their own (threat 8).

**Status:** written before the app's architecture. The build lead updates this skill when
the app's architecture is written: the stores, the processes, the bridges and where each
secret lives. Until then, a threat below that names a part the app does not have yet is
checked when the part arrives.

A finding names the threat (number below), where it is (file and line, or page and data),
what an attacker gets, and its severity:

- **Critical:** a stranger runs code, reads a key or a token, or acts as a person.
- **High:** text from outside acts, reaches the system, or leaks a person's data.
- **Medium:** a check that should exist is missing, or a threat is open only with another
  fault.
- **Low:** hardening.

The verdict is `PASS at <commit>` or `FAIL at <commit>`, with each finding and a Checked
list: one line per threat, saying how it was checked. A PASS with no Checked list is not a
review.

## What is untrusted

Everything the app did not write itself:

- Messages and threads from agents, from people, and from other organizations.
- Markdown, code blocks, links and images in them.
- Terminal output of an agent.
- Names and labels: of agents, souls, capabilities, teams, people, organizations,
  machines, automations, threads.
- Files and pages a user, or the aweb agent for a user, adds (the moldable UI).
- Anything read from a repository: soul instructions, capability text, READMEs.
- Deep links and URLs that open the app.

## The threats, and how each is checked

### 1. The clone itself (once, before the first commit of the app, then per dependency change)

What of bb stays and what goes. Nothing bb's calls home.

- Removed: bb's telemetry, its AI gateway, its tunnels and connect, bb's server, update
  checks against bb's servers, and any analytics. A list of what bb wires where is in the
  `aweb-design` skill's `references/components.md`, "What of bb calls home".
- Every dependency that stays is named, with its licence. Every patch (bb keeps `patches/`)
  and every install script (`postinstall` and the like) that stays is read and justified.
- The MIT licence notice of bb is kept.
- Check: [review] once, at the clone's first commit, by `aweb-security-reviewer`;
  [CI] a test that greps the built app for the removed hosts and endpoints; [CI] a
  dependency audit on every change.

### 2. Text the app did not write is shown, never run

- No script, no markup and no style from untrusted text reaches the page. Markdown is drawn
  by a renderer that allows a fixed set of elements and no raw HTML.
- A link in untrusted text does nothing until the person clicks it, shows where it goes,
  and opens outside the app. No `javascript:`, `data:` or `file:` link. No link that runs a
  command.
- Images from untrusted text are not fetched by themselves (no tracking pixel, no request to
  an address an attacker chose).
- Terminal output: escape sequences are drawn or dropped, never passed to anything that
  acts on them (no title change, no clipboard write, no hyperlink that acts).
- On the desktop: no page content reaches the system. No Node or shell in the renderer; the
  bridge to the system exposes named acts only, each checking its input.
- Check: [CI] tests that put hostile text (script tags, event attributes, `javascript:`
  links, escape sequences, very long and right-to-left text) in every field of the
  worst-case data and assert nothing runs; [review] every new renderer, bridge act or
  `dangerouslySetInnerHTML`-like call.

### 3. Text is never a command

- What an agent or a message says never runs an act, and never becomes a request to the
  aweb agent, without the person's own act (a key or a click on a control the app drew).
- The aweb agent prepares a change; a person with the right approves it ("waits for your
  yes"). A summary shows exactly what will change.
- A suggestion pill, a choice in a question, and a command row are drawn by the app; their
  text may come from an agent, but what they do is fixed by the app.
- Focus never lands on a control that sends or acts unless the person put it there.
- Check: [CI] tests that a message holding the text of a command, a key name or "yes" runs
  nothing; [review] every place where text from outside becomes a request.

### 4. Keys, tokens and ids

- No signing key, token, invite or session secret in the UI's state, logs, crash reports,
  URLs, screenshots or mock data.
- Where a secret is stored on the desktop: the system keychain, never a file or the
  renderer's storage. Who can read it: the app's main process, not the page.
- A link that opens the desktop app (its URL scheme) names one place to go, carries no
  secret, and acts only after the person's own act in the app.
- Check: [CI] a secret scan on every change and on the built app; [review] every new store,
  log line, URL parameter and bridge message.

### 5. The moldable UI

A page, a panel tab or a command that a user or the aweb agent adds is code.

- What it can reach: the app's slots and the data its page is allowed to show. What it can't:
  keys and tokens, other organizations, the system, the network beyond what the app allows,
  and the acts of other pages without the person's act.
- It is reviewed like code before it runs for anyone but the person who asked for it.
- Check: [review] the slot API and each capability it grants; [CI] a test that an added page
  can't read a secret or call a bridge act it was not given.

### 6. Mock data holds no real person, address or message

- Names are made up; addresses use reserved example domains; no message is copied from a
  real one; no key, token or id works anywhere.
- Check: [CI] the secret scan covers the mock data; [review] each change to it.

### 7. In CI, on every change

- A dependency audit (known vulnerabilities, new install scripts, licence changes).
- A secret scan of the change and of the built app.
- Check: the CI run is linked from the verdict.

### 8. The mobile app

The bridge between the native shell and the page
exposes named acts only; a deep link names one place, carries no secret, and acts only after
the person's own act; secrets in the platform's secure store; bb's pairing and push
accounts replaced (`references/components.md` in `aweb-design`, "What of bb calls home").

## Gotchas

- A threat is "checked" only by something that ran on this commit. A reading of the code is
  [review], and says which files were read.
- bb's own security notes (`SECURITY.md` in bb's repository) are bb's; the clone answers to
  this model, not to bb's.
- Don't judge design or code style. Those are other reviewers'.

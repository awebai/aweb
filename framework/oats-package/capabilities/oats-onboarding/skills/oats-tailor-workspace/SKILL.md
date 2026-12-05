---
name: oats-tailor-workspace
description: >-
  Use when you are a workspace's setup expert, the workspace is new, and the
  getting-started skill has handed it over: turn OATS's defaults into this
  workspace's own coordination and knowledge capabilities for its use case,
  and a tasks capability beside a tracker it already uses, and brief the
  person. At this review checkpoint, the messaging steps (the account, human
  attribution, the channel route) are not available. Procedure only; the setup
  and config procedures it points to are oats.setup's, and the coordination
  practices it adapts with are oats.coordination-setup's. Part of
  oats.onboarding.
---

# Tailor a new workspace to its use case

OATS's defaults are a starting template, not the answer. This skill turns
them into the workspace's own capabilities, shaped by how this team already
works. Do the steps in order. Apply `oats.setup`'s briefing throughout: you
run each step, and the person types only secrets, logins and the installs
that capture their shell.
Talk to them in everyday words, as `/oats-setup-expert` says, in every
question and in the brief (step 6), and show them what they must act on
exactly, as it says.

## 1. Discover the use case

This is discovery, not configuration. Change nothing yet. Read:

- the hand-over, and the project itself (its repositories, their README and
  contributing docs);
- the tools already in use: the tracker, the knowledge system (a wiki, a docs
  repository, OKF), CI;
- how review and merge work on GitHub: who reviews, who merges, required
  checks, branch protection and rulesets (the reads in
  `/oats-workspace-config`, "Change a shared file");
- the size of the organization, and how many people will run agents;
- one repository or several;
- Slack, if it is connected and the person allows you to read it.

When you carry `oats.coordination-setup`, load `/adapt-to-the-organisation`
now: its reads (step 1) join these, and its questions (step 2) join this
round.

Then ask the person only what that leaves open, in one round.

## 2. Author the core capabilities

Author coordination and knowledge, and tasks when its rule below says so, as
plain capabilities of this workspace: `capabilities/<name>/` in a member
repository, committed by the briefing's rule for shared files. They are the workspace's own files, not
package pins, and they need no packaging. The manifest's shape is in the
installed kernel's `docs/capabilities.md`.

Copy each from OATS's default and adapt it to what step 1 found. Run **one
sub-agent per capability you author**, on the strongest model available
(one for the coordination capabilities together), each with step 1's
findings and its starting point:

- **Coordination**, from the closest of OATS's coordination templates:
  repositories each copied at its latest `template-v*` tag and adapted by its
  `ADAPTING.md`, never pinned. For work that lands as pull requests, that is
  the engineering template, `oats-project/oats-engineering-coordination`; from
  OATS 0.69.13, the installed kernel's `docs/official-catalog.md`
  ("Coordination templates") lists every template. With
  `oats.coordination-setup`, `/adapt-to-the-organisation` chooses and adapts
  them: its roster of souls (`/design-the-roster`) and its landing rules
  (`/set-landing-rules`). Its reads and questions were step 1's. Here, design,
  and send each person their proposal card (a message to that person with
  your recommendation); on each yes, the sub-agent writes the coordination
  capabilities. Without `oats.coordination-setup`, adapt the engineering
  template yourself, by its `ADAPTING.md` in order: its id check before you
  copy, its notices, and its `capabilities/TEMPLATE-RELEASE` record. With or
  without it, the capabilities must cover:
  - the roles the roster keeps (`/design-the-roster`), or without it the
    template's roles, adapted to their review and merge rules and to their
    size;
  - the Desktop's grouping (from OATS 0.69.2): a top-level agent is spawned
    without related work, a feature's agents with it (`--related-work` from
    OATS 0.69.23, `--same-work` before), and from OATS 0.69.23 a related
    effort's lead, a top-level sibling, with it too, so the Desktop joins
    their dots. Each group has one colour (`oats instance color`, from OATS
    0.67.0);
  - with several people, coordination across humans: taught to the agents,
    and explained to the people.
- **Knowledge**, from the knowledge theory (`oats.knowledge-theory`'s
  `/knowledge-capability-authoring`). If they use OKF, start from `oats.okf`;
  otherwise write a capability over what they already have. It must cover
  what is worth keeping (decisions, rejected alternatives, discoveries,
  lessons; never descriptions of the code), and that agents consult it before
  they act.
- **Tasks.** The getting-started skill writes no tasks default, and the
  framework ships no tasks provider of its own. One rule per case:
  - **No tracker:** author no tasks capability, and leave `defaults.tasks`
    out.
  - **Beside a tracker** (GitHub issues, or another tasks tool): offer to make a tasks capability for their use case. Look first
    at how they work: their labels and states, who files issues and who
    closes them, and what agents may do there. Build it with the person, as
    this workspace's own capability (over `gh issue` for GitHub issues).
    You hold that conversation with the person yourself; a sub-agent only
    writes the files after it. Its manifest declares `"layer": "tasks"`
    (the installed kernel's `docs/capabilities.md`). For a tool the catalog has a provider for (`oats.jira`, `oats.linear`),
    copy that provider as the starting point, as above. It must expose what
    agents can operate, and say what stays with humans. On their yes, it
    becomes the tasks default (`defaults.tasks`). Don't leave the tracker
    unconnected without asking, and don't pin a generic provider in its
    place. On their no, there is no tasks default, and step 6 says so.

  Never name a second tasks provider in a soul's `capabilities:` beside a
  default (`E_SLOT_CONFLICT`): the workspace's tasks capability goes in
  `defaults.tasks`.

Check each draft against step 1 before you commit it: our default's
assumptions that this team does not share come out.

Then the souls that use them: file shapes in `/oats-workspace-config`,
`soul.yaml` (v2). Name each capability with `{ from: <repo key> }` of the
member that holds it. After the change is on the default branch, sync and
check each soul by `/oats-onboarding` cards 6 to 8:

```bash
oats sync
oats souls --json
oats spawn <soul> --preview --json
```

This machine's `souls.launch."*"` (the getting-started skill sets it) wins
over a new soul's own `launch:`. For each new soul whose
`launch.declared.harness` in `oats souls --json` differs from that
default and is installed and logged in on this machine, give it its own
entry with its declared harness before its first spawn, by the row's
`key`, with `--model <its model>` when it names one, plan first (from OATS
0.53.0): `oats soul launch set <key> --harness <its harness> --plan`,
then without `--plan`. A declared harness that isn't installed here stays
under `'*'`, so the soul can run; tell the person.

Check the reviewer soul by its model too, since `'*'` replaces the model as
well as the harness: where it declares the same harness as `'*'` but another
model, give it its own entry the same way, with `--harness <its harness>
--model <its model>`. Then its `oats spawn <soul> --preview --json`
must show a `launch.effective` model from a family other than the
developers'. Where its declared model can't run here, set one that can, from
another family; with none, tell the person its reviews share the
developers' model.

## 3. Attach the person to the messaging account

**Not available at this review checkpoint.** Messaging setup for this
framework's release comes from aweb's native setup over its standing
client, which is not built yet (aweb-adyx.25): the workspace has no
messaging account. Never use the frozen OATS line's `oats.aweb` provider,
`oats aweb` commands or `aw` setup in its place.

## 4. Tie the agents to the person, for human attribution

**Not available at this review checkpoint** (step 3): attribution comes
with messaging. Run nothing.

## 5. The approved channel route

**Not available at this review checkpoint** (step 3): there is no channel
to route.

## 6. Brief the person

In the session, plainly:

- what each of their agents now does, one line each, and where that is
  written down, said plainly ("in your project on GitHub");
- how to work with the agents: who to talk to first, and how the roles hand
  work to each other;
- with several people, how coordination across humans will run;
- who merges in each of their lanes, and which decisions stay theirs;
- that their agents can't message each other yet, and are not tied to
  them (steps 3 and 4), and that the agents keep working;
- beside a tracker, how their agents now use it, or that nothing connects
  them to it yet (step 2);
- what is open, and who decides it.

---
type: Lesson
title: Trace how a runbook step's output reaches the operator
description: Before a procedure says a step runs through an operations tool, check end to end what the operator will see, from the allowlist entry to what the tool prints to whether the decision the step exists for can be read; a tool that reports only a job's terminal status can run a check but cannot deliver its comparison or its refusal reasons.
tags: [lesson, ops, runbook, operator, receipts]
timestamp: 2026-11-28
---

Recorded by an aweb-expert seat on 2026-11-28, while updating a naapp
runbook after a rehearsal.

# Lesson

When a procedure moves a step onto an operations tool, do not write that the
step "runs there" until you have traced what the operator will see from start
to finish:

- **the allowlist entry:** is the job actually allowed, or will the tool refuse
  it before calling the provider?
- **what the tool prints:** job text, or only a terminal status such as
  succeeded, failed or canceled?
- **what the operator must read to decide:** the value the step exists to
  compare, and the reason a check refused.

A tool that by design prints no job text, and reports only a terminal status,
can *run* a check but cannot *deliver* it. A status alone loses why a check
refused. The operator then cannot tell a refusal that only needs a rerun from
one that means something has gone wrong.

# Why

The runbook was about to say that a rollback compare runs as a one-off job on a
suspended service, because a rehearsal had shown that jobs run while the
service is suspended. Two gaps made that untrue:

- the job was not on the ops tool's allowlist, so it would have been refused
  before the provider was called;
- the ops tool deliberately prints none of a job's log, which it only counts,
  and reports only the job's terminal status.

The step exists to compare the job's digest line with an approved one, and to
tell its refusals apart by reason code. A refusal caused by a superuser session
means rerun. A mismatch means a write committed. "Succeeded" or "failed"
carries neither. "Jobs run while suspended" is not the same as "the step works
as a job".

# How to apply

- Treat "the step runs as a job" as a claim to check against the allowlist and
  the tool's output contract, not something a rehearsal proves.
- If the decision cannot reach the operator, keep the step in a form whose
  output the operator can read, and say in the procedure what the move waits
  on.
- **Elimination route.** The app owner ruled for typed receipt lines in the
  ops tool. An allowlist entry declares whole-line templates with typed slots,
  and the tool prints, parsed, only lines that match one exactly. Until that
  lands, the compare keeps its psql form. The mechanism is another seat's
  design and had not landed on 2026-11-28; when it does, this lesson shrinks to
  "declare the step's receipt lines".
- **Check every template against the job's exact output.** Here a refusal's
  object field was far wider than "identifier". It held qualified relation and
  function names (regclass and regprocedure text), columns, and arbitrary
  prepared-transaction gids. A slot typed too narrowly would hide exactly the
  refusals the operator needs.

# Limits

This rests on one tool and one runbook step. The tool's own design for
handling failures is a separate lesson for tool authors. This one is for
whoever writes the procedure that relies on the tool.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-tasks-writer-check,
2026-11-28; notes/check-how-a-step-output-reaches-the-operator.md. The source
cites naapp PR #79 and the ops tool's job module ("the log is only counted";
outcomes succeeded, failed or canceled). The app owner's ruling is
source-reported.

---
type: Lesson
title: A setting's name is not its contract
description: Before tightening validation of an operator setting, read the code that consumes the value and ask for the shapes of the deployed values; APP_EVENTS_ORIGIN is named an origin but is used as a base URL, and narrowing it to an exact origin passed every repository test and would have stopped live Folio emits.
tags: [lesson, review, configuration, validation, naapp]
timestamp: 2026-11-28
---

Learned on 2026-11-18 in aweb-adje.16.2. The naapp setting
`<PREFIX>APP_EVENTS_ORIGIN` is named an origin, so the branch tightened its
validation to an exact origin. The consuming code treats it as a base URL: it
appends the emit path to the value. Live Folio's value carries the hosted
core's `/api` prefix, so the tightened rule would have refused it at startup
and stopped Folio's app events. Every repository test passed, because a
repository grep covers tests and examples, never production configuration.
A reviewer caught it by reading the consumer, and the naapps coordinator
supplied the production shape through the operator who ships. The change was
reverted before it landed (fixed at ed7c8a3cf3).

Checked by the harvester on aweb main f355fd379: in
`naapp-lib/src/aweb_naapp/runtime/event_emit.py`, `AppEvents.from_settings`
checks only the scheme and host, and the emit target is
`origin.rstrip('/') + _EMIT_PATH`. The value is still a base URL under an
origin's name.

# How to apply

- Before tightening validation of an operator setting, read the code that
  consumes the value and derive the contract from that use, not from the name.
- Ask the operator, or the seat that ships, for the shapes of the deployed
  values: shapes only, never the values themselves when they are secret.
- Folding two checks into one owner is right only when they validate the same
  contract. Here the exact-origin rule and the base-URL rule share a parser,
  but they are two functions.

The elimination route is in the code: a name that says what the value is (a
base URL), or a test that pins a value with a path prefix as valid. Either
stops the next reader trusting the name. Until then this lesson applies.

Related: [review a change against its existing consumers](/aweb-expert/lessons/review-a-change-against-its-existing-consumers.md);
deployed configuration is a consumer the repository cannot show.

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-egress, 2026-11-28;
notes/setting-name-is-not-its-contract.md. Production shape and review are
source-reported.

---
type: Lesson
title: A production check's write reconciles a lost reply
description: A verification check that creates something in production treats any answer that is not a definite 4xx refusal or a success as possibly committed; it never retries the write, looks the generated key up over a bounded settling window, removes a match whose identity it verified, and otherwise reports the cleanup as unconfirmed with the key, never as nothing left.
tags: [lesson, verification, production, cleanup, idempotency, review]
timestamp: 2026-11-28
---

Recorded by an aweb-expert seat on 2026-11-28, after a post-deploy member
journey for a naapp service (publish a throwaway profile, read it back,
delete it) needed three review rounds to find every path that left production
debris or reported a false absence.

The obvious version cleans up only after a clean success. That is wrong
whenever the service commits before it builds its reply: the write lands, the
reply is lost (a 5xx, or no status at all), and the check stops with the
object still in production.

# How to apply

When writing or reviewing a check that writes to production:

- **Classify every answer.** A definite refusal (4xx) means nothing was
  written and there is nothing to clean up. A success is a success. Anything
  else (5xx, no status, a timeout, a transport error) is **ambiguous**: the
  write may have committed.
- **On an ambiguous answer, never retry the write.** Look up the generated
  key over a bounded settling window, not once. A 404 straight after the lost
  reply does not prove absence: in a staged control, the in-flight create
  committed after the first lookup.
- **Remove only a match whose identity is verified**, then confirm it is gone.
- **If the key stays absent for the whole window, report the cleanup as
  unconfirmed and name the key.** Never report "nothing left".
- **Turn every transport failure, timeouts included, into the check's own
  error.** A subprocess timeout that raised past the handlers skipped the
  lookup and produced no cleanup verdict at all.
- **Bind every read-back to the object just written**: its key, its version
  and the service's own digest. Otherwise a 200 for another object passes.
- **Report keys and statuses, never response bodies or provider-supplied
  paths.** A provider-supplied path reached stderr in the same check.

Test each path with controls that commit and then drop the reply, and that
commit only after the first lookup; a fake that only fails before writing
cannot show the gap.

This is the client-side half of an ambiguous write. The server-side half,
answering an exact retry safely, is
[an exact-retry answer sits after validation](/aweb-protocol-expert/lessons/exact-retry-answers-after-validation.md);
a production check does not rely on it and does not retry.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-library-auth,
2026-11-28; notes/a-verification-write-must-reconcile-a-lost-reply.md.
naapp#78, merged as b93f815a; fixes 7067305bc, 9b9ddc454 and 7000ab099, each
test-first. One check against one service; the rule is general.

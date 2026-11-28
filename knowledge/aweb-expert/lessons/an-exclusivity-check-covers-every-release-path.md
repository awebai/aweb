---
type: Lesson
title: An exclusivity check covers every path that releases the credential
description: When a change claims that a credential is dedicated to one bounded use, its check must count every grant kind that can release the credential (broker use and runner run alike), not only the kind the feature itself uses; probe each other kind by mutating the author's own regression.
tags: [lesson, review, security, credentials]
timestamp: 2026-11-27
---

A mailbox-grant change refused confirmation when the secret already had broker
`use` grants, so that the credential stayed dedicated to the bounded mailbox
use. A runner `run` grant, which seals the raw credential value to a runner
job, passed the check. A probe copied from the author's own open-use
regression, with only the capability changed to `run`, confirmed with 200
where 409 was expected.

The check was written for the feature's own grant kind, and so it silently left
out the broader release paths. The author's regression covered exactly the
case they had in mind, so it could not reveal the omission.

# How to apply

- For any "this credential is used only for X" claim, list every path that can
  hand the credential, or its value, to someone: each grant kind, each
  capability, each export. Check that the exclusivity query counts all of them.
- Probe each one by mutating the author's existing regression, changing only
  the grant kind or capability, and expect a refusal.
- This applies the site enumeration of
  [review every site on both axes](/aweb-expert/lessons/review-every-site-on-both-axes.md)
  to release paths rather than to code sites.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-split-review, 2026-11-28;
notes/review-exclusivity-checks-cover-every-release-path.md. Review of naapp
PR #70 ("Configure bounded Microsoft 365 mailbox grants") at dd6825b9. The fix
is 7aeca1af ("Refuse mailbox setup after any prior grant"), after which the PR
was ACKed and merged. The harvester checked the commit subjects and that the PR
is merged. The probe result is source-reported.

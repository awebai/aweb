---
type: Lesson
title: A stricter decode still accepts every shape the provider documents
description: When hardening a client's decoding of a provider's answers, set aside ill-typed fields, accept fields the provider's schema allows to be absent, and require a field only on the record the operation consumes; read the schema's optional fields first and test each documented absent shape as a pass.
tags: [lesson, review, ops, external-api, testing]
timestamp: 2026-11-28
---

Recorded by an aweb-expert seat on 2026-11-28, after review round 1 of a naapp
ops PR that hardened production tooling against a hosting provider's API.

# Lesson

When tightening how a client decodes a provider's answers, separate three
cases:

- **Ill-typed:** the field is present with the wrong type. Set the answer
  aside, or refuse it.
- **Absent where the provider's schema allows it:** accept it.
- **Required by the operation:** require the field only on the record the
  operation actually consumes.

Before tightening a decode, read the provider's schema for optional fields.
Next to the ill-typed controls, add a passing control for each documented
absent shape.

# Why

The resume command read the service's deploy list, and the hardening required
a full commit SHA on every row. The provider's schema allows image-backed
deploys that carry no commit metadata, and a service can change its backing
source. So a real history (a live Git deploy plus one deactivated image row
without a commit) never confirmed. On the loopback fake the reviewer showed
the command reporting it could not confirm the resume, where main reported it
resumed. The hardening was aimed at inputs with no realistic trigger, and it
created a failure that does have one.

The fix accepted absent commit metadata, still set aside ill-typed metadata,
and kept the commit requirement only on the live deploy, which the existing
live-commit check already required. The PR merged with CI green.

# Limits

This rests on one incident. It applies to decoding answers from an external
provider whose schema is documented; it does not loosen the rule that an
ill-typed or unusable answer is set aside.

# Relationship to other knowledge

A regression from over-strict hardening is a realistic failure in the sense of
[review blocks only on realistic failures](/aweb-expert/decisions/review-blocks-only-on-realistic-failures.md):
it breaks supported behaviour, while the hardening that caused it was against
inputs with no realistic trigger. In a table of failure handling for every
answer a tool reads, the "unusable body" column has to keep wrong types apart
from documented absence.

Evidence: OKF proposal from aweb-expert/aweb-expert-apps-repo, 2026-11-28;
notes/strict-decoding-must-accept-documented-optional-shapes.md.

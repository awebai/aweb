---
type: Lesson
title: Same-second ID certificates are one certificate
description: An ID certificate's identity is the digest of its canonical fields without the signature, and issued_at resolves to the second, so two issuances within one second with the same fields are one certificate; a test that needs another certificate crosses a second boundary and asserts the IDs differ, and byte-identical read-back means equal certificate ID.
tags: [lesson, testing, identity, id-certificates]
timestamp: 2026-12-02
---

An ID certificate's `certificate_id` is the SHA-256 of its signing bytes: the
`aweb.id-certificate/1` prefix and the canonical JSON of the certificate
fields, with no signature (`docs/id-certificates.md`, the signing block).
Its `issued_at` is RFC 3339 to the second: awid's `idRecordTime` formats
`now` with no fractional part. Two issuances within the same second for the
same subject, domain, parent, kind and issuer key therefore produce the same
canonical fields, the same `certificate_id`, and, because Ed25519 signing is
deterministic, the same signature. They are one certificate.

This cost a wrong green. A first draft of a B10 person-lane test that should
refuse an import when the registered head is *another* certificate passed
because both approvals ran in the same second: the "other" leaf was the
registered one, and the test exercised nothing.

# How to apply

- A test that needs a second, different certificate for the same subject,
  parent and issuer key (head, supersession, re-issue, "another certificate"
  cases) must cross a second boundary between issuances, or change a signed
  field, and must assert that the two certificate IDs differ before relying
  on the difference.
- "Byte-identical read-back" of a registered leaf means the registry's
  current certificate ID equals the issued leaf's ID. No registry contract
  offers a whole-envelope byte comparison, so a review does not ask for one.
  The B10 import row of `docs/design/aweb-cli.md` on one-organisation states
  the check this way.

This is one case of [a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md):
the "different certificate" premise is itself something the test must show.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-wake-fixes, 2026-12-02;
notes/id-certificates-same-second-are-identical.md. Checked by the harvester:
`idRecordTime` in `cli/go/awid/id_issuance.go` and the `certificate_id`
definition in `docs/id-certificates.md` at aweb main 8a93651be; the import-row
change dc1db6474 is on one-organisation.

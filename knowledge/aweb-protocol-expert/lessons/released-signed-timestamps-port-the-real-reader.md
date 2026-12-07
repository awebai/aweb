---
type: Lesson
title: A Go reader of a released signed artifact ports the SDK's timestamp reader
description: A Go verifier of a released signed artifact must accept exactly the timestamps the released Python SDK accepts; port the deployed reader (the profile's Z rule, then CPython 3.12's C fromisoformat), prove the port with a differential against the real SDK, and freeze SDK-generated shared vectors. A spec silent on grammar does not license a narrower one.
tags: [lesson, conformance, cross-language, timestamps, signing, vectors]
timestamp: 2026-12-06
---

The first Go verifier of the registry's team key act parsed its timestamp with
`time.RFC3339Nano`. The SDK reads it with
`parse_zoned_timestamp(..., SIGNED_TEAM_KEY_ACT)` in
`awid/src/awid/utc_timestamps.py`: every `Z` becomes `+00:00`, then
`datetime.fromisoformat`, and the result must carry a zone. The registry
accepts acts signed with a space separator or a `+0000` offset and serves the
original bytes. Go then called a valid act malformed, and the hosted team
create reported the team as *contradicted*. The author had listed the
narrower parse as a limit that produced *unconfirmed*. That was wrong twice:
it was an interoperability refusal, and its outcome was contradicted.

# How to apply

- **Port the reader the deployment runs.** That is CPython 3.12's C
  `_datetimemodule`, not `_pydatetime`, whose `int()` accepts more. Its quirks
  are part of the accepted domain. It takes any one-character separator,
  multi-byte included. It ignores text after the time fields once a zone
  follows. It reads a fourth time field as a fraction. It treats a zone with
  zero whole seconds as UTC, whatever its fraction.
- **Prove the port with a differential.** Generate a large mutated corpus,
  let the real SDK judge every string, and compare. This found the separator
  width and the zone-fraction rule, which reading the C from memory had
  missed. The O8 run covered 1,002,362 strings with 0 mismatches.
- **Freeze SDK-generated vectors and test both sides.** A curated, named
  vector set whose expected values the SDK produced is read by both the Python
  and the Go tests, so it has the real consumers that
  [frozen vectors need a real consumer](/aweb-protocol-expert/lessons/frozen-vectors-need-a-real-consumer.md)
  asks for.
- **Kill each branch with a mutant.** Add a vector when a mutant survives, and
  delete branches the profile cannot reach.

This sharpens the "accepted domains" point of
[shared vectors prove only what they pin](/aweb-protocol-expert/lessons/shared-vectors-prove-only-what-they-pin.md).
When an artifact is already released and signed, its accepted domain is
whatever the released SDK reads. It is not whatever grammar the spec seems to
imply.

**Status (verified 2026-12-06):** the port, its tests and
`test-vectors/trust/team-key-act-timestamp-v1.json` landed in acd8c467de, on
aweb `one-organisation`. The differential count and the mutation results are
the source's report; the harvester did not re-run them.

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-registry-proof, 2026-12-06; notes/released-signed-timestamps-port-the-real-reader.md.

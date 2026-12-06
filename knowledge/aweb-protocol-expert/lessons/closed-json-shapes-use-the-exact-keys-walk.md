---
type: Lesson
title: A closed JSON shape in the Go client uses the exact-keys walk
description: When a reviewed contract fixes an exact JSON shape, Decode with DisallowUnknownFields or Unmarshal into a map accepts case-variant keys, duplicates and trailing data; read it with the existing exact-keys walk, then check the field count, and use strictjson only where its printable-ASCII profile is part of the contract.
tags: [lesson, go, json, aweb-cli, review]
timestamp: 2026-12-05
---

When a reviewed contract fixes a JSON shape exactly (a closed service answer
table, a pasted code of exactly these fields), the idiomatic Go decoders do not
enforce it. `encoding/json` matches struct keys case-insensitively, keeps the
last of duplicate keys, and a single `Decode` ignores whatever follows the first
value. `DisallowUnknownFields` stops none of these; `Unmarshal` into a
`map[string]json.RawMessage` silently collapses duplicates. All of it is
documented library behaviour, so no test catches it unless someone writes the
neighbouring inputs.

In aweb-adyx.16.5.1 (`aweb id human link`) the first head read a 202 answer of
exactly `{"code": ...}` with one `Decode` plus `DisallowUnknownFields`, and the
pasted link code with `Unmarshal` into a map. Review returned it: the client
accepted the answer followed by a second document or trailing text, accepted
`{"CODE": ...}`, and accepted a link code with two `service` members.

# How to apply

- Write the neighbours as failing tests first: a trailing document, trailing
  text, a case-variant key, a duplicate key, an extra key and a missing key.
- Read the shape with the client's existing exact-keys walk (`checkExactKeys`
  in the `aweb` command package, beside the standing-wake code): one object,
  only the named keys, no duplicate or case-variant key, nothing after it. It
  does not detect a missing key, so check the field count, then unmarshal each
  field. Reuse it rather than writing another decoder.
- **Rejected: `internal/strictjson` for display text.** It is exact too, but it
  also restricts strings to printable ASCII, which is the signed-artifact
  profile. Using it where the contract carries display text (an address, a
  name) adds a character restriction nobody agreed. Use it only where that
  profile is itself part of the contract.

This is the Go-client instance of the rule in
[released clients are a permanent constraint](/aweb-protocol-expert/decisions/released-clients-are-a-permanent-constraint.md)
that malformed input is refused: an input the contract does not describe is
malformed, even when the standard decoder would accept it.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-registry-proof, 2026-12-05; notes/closed-json-answers-use-checkexactkeys.md.
Task aweb-adyx.16.5.1, 2026-12-05/06: returned head 28fa70ce3e (review RETURN
89cc9793 and follow-up 579f6166 rejecting strictjson for display text); fix
1792f4b5a1 with failing tests first, ACKed (ac90d75e, 7db1413c). At harvest the
fix was on the source's review branch, not yet on `one-organisation`; the
exact-keys walk itself is on `one-organisation`.

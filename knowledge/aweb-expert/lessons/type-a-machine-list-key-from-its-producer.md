---
type: Lesson
title: Type every machine-list key from its producer's own type
description: A consumer's reads tell you which keys of a contract's machine list matter, not their types or what "absent" looks like; open the producer's struct, JSON tag and omit behaviour for every key. Go's omitempty never omits a struct such as time.Time, so an unset time prints the zero instant; only omitzero omits it.
tags: [lesson, contract, protocol, review, go, json]
timestamp: 2026-11-29
---

Recorded by an aweb-expert contract seat on 2026-11-29, while writing the
standing-wake delta vectors from aw's wake package on the one-organisation
branch.

# The discovery

The approved wake contract (v1) typed `wake_register`'s `controls` key as an
array of strings. aw decodes it as a bool, and the released provider sends
`controls: true` or `controls: false`. No released writer or reader uses an
array. The error passed review by both sides, because the machine list had been
built from a crosswalk of the provider's calls, that is, from the consumer's
reads.

Typing the status keys the same way, from the producer, found two more errors
that the crosswalk had copied from the consumer:

- **A key read but never written.** The provider reads
  `channel_core.last_state`, but the producer's status type has no such field.
- **Absence that is not absent.** The producer's `time.Time` fields carry
  `omitempty`. Go's `omitempty` never omits a struct value, so an unset time
  is printed as the zero instant (`0001-01-01T00:00:00Z`) instead of being
  left out. Only `omitzero` (Go 1.24+) omits a zero struct.

Protocol coordination accepted the erratum, and the integration coordinator
verified it independently.

# How to apply

When you write or review a contract's machine list (a key list, a vector or a
schema):

- Take the set of keys that matter from the consumer's reads.
- For each key, open the producer's type: the struct field, its JSON tag and
  its omit behaviour. Record the exact wire type.
- For each optional key, state what "absent" looks like on the wire: left out,
  `null`, or a zero value such as the zero instant.
- Flag any key the consumer reads that the producer never writes.

A reviewer checks the same thing: a list whose types were not taken from the
producer is not reviewed, however many sides read it.

The elimination route is a vector that the producer's real code writes and the
consumer's tests load. Until a machine list has one, this lesson applies to
writing it and to reviewing it.

Related: [review a change against its existing consumers](/aweb-expert/lessons/review-a-change-against-its-existing-consumers.md)
is the reverse direction: a consumer's view tells you who depends on a key, and
only the producer tells you what the key is.

Evidence: OKF proposal from aweb-expert/aweb-expert-aw-contract, 2026-11-30; notes/type-contract-keys-from-the-producer.md.

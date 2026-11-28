---
type: Lesson
title: Choosing a key wrap is choosing among local keys, after verification
description: An envelope can carry several wraps for the same identity, so the reader takes the wrap its active key opens first, then the archived key a wrap names, never the first matching wrap; signature and content checks run before any key lookup, and the selection has one owner shared by the direct client and the custody host.
tags: [lesson, e2ee, encryption-keys, rotation, custody, aw-cli]
timestamp: 2026-11-28
---

An envelope can carry several wraps addressed to the same identity. After a
sender rotation, a self-addressed message has a delivery wrap to the older key
and a sender copy to the active key. The first archived-key reader took the
first wrap whose identity fields matched and loaded the key that wrap named.
It refused that message as `encryption_key_missing`, although the active key
opened it.

The contract already states the rule: the recipient chooses the wrap whose
`recipient_encryption_key_id` matches a local private key
(`docs/e2e-messaging-contract.md`, the key-wrap rules before "Associated
Data"). The traps below are what it does not say.

# How to apply

- **Choose among local keys, not among wraps.** Take the wrap the active key
  opens first. Only then take an archived key that a wrap names. "Open the
  archived key the wrap names" holds only after this choice.
- **Verify, then choose.** Run the signature and content-hash checks before
  any key lookup. A lookup that runs first turns a tampered envelope into
  "key missing", a misleading row-local code.
- **One owner for the selection.** The custody host had its own copy of the
  first-match rule. The direct client and the custody host must share one
  selection.
- **Before adding a lenient path keyed on an error type, list every producer
  of the equivalent failure**: local, custody and provider. A grant listing
  aborted because custody's row-local refusal codes were not mapped to the
  typed decryption error that listings recognise.

This refines the reader rule in the e2ee rotation decision on lineage ordering
(proposed in the same source's earlier harvest, not on main when this lesson
was written): "readers open the archived key the wrap names" applies after the
active key has been tried.

# Status

On aweb main since 2026-11-28: 55d6f7a2e8 (open the wrap a local key matches,
verify evidence first, keep grant placeholders row-local), merged in
9968c1270a.

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-e2ee-rotation, 2026-11-28; notes/wrap-selection-must-prefer-a-loadable-key.md.
The protocol-owner and code-review findings are source-reported. The harvester
checked the contract text and that the fix commit is on main.

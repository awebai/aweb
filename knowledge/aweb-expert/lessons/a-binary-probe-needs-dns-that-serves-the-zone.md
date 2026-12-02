---
type: Lesson
title: A binary probe needs DNS that serves the zone
description: The cmd/aweb tests' real stack serves its _awid zone on a private DNS port that only the in-process resolver dials, while the built aweb binary uses the system resolver; a binary probe of a DNS-reading command needs a stack whose DNS serves the zone, and a result that stopped at "has no _awid record" is not evidence for the command.
tags: [lesson, testing, dns, awid, evidence, venue]
timestamp: 2026-12-02
---

An interface probe ran `who` and a person's approval through the built aweb
binary against the local real stack of the `cmd/aweb` tests. Both stopped at
"`<domain>` has no _awid record". That was the venue, not the commands: the
stack answers for its domain only on a private DNS port on 127.0.0.1, which its
`TXTResolver` dials for the in-process execute functions. The binary's commands
build a plain `awid.NetTXTResolver{}` and ask the system resolver, which knows
nothing of the zone.

# How to apply

- For a binary-level observation of a command that reads a domain's _awid
  record (`who`, a person's approval, import, team certificate commands), use
  an environment whose DNS serves the zone: the user-paths stack's CoreDNS or
  the federation journey's DNS.
- Otherwise call the command's execute function in process with the stack's
  resolver.
- Say which venue each result came from. A binary result that stopped at DNS
  is not evidence for the command's behaviour.
- Commands that do not read DNS (refusals at selection, a receive with a bad
  subject) can be observed through the binary on the local stack.

This applies [a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md)
to probes: a failure counts only if its text names the property under test, and
"has no _awid record" names the venue's DNS.

Evidence: OKF proposal from aweb-expert/aweb-expert-wake-fixes, 2026-12-02;
notes/aweb-binary-cannot-use-test-stack-dns.md (interface probe for install on
the 1fb5d51a22 tree). The resolvers were checked by the harvester at aweb
one-organisation 365c950b31 (`cli/go/aweb/cmd/aweb/stack_test.go`, `who.go`).

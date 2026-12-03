---
type: Lesson
title: A temporary HOME does not isolate the macOS keychain
description: aweb keeps a person's key through go-keyring, which on macOS is the user's login Keychain whatever HOME says. A local run of a person-path build, or of a mutant that gets past the terminal check, can create or read an entry in the developer's real keychain; only the mock keyring or a Linux container with no secret service is isolated.
tags: [lesson, testing, mutation, keychain, safety]
timestamp: 2026-12-03
---

Pointing HOME and the XDG directories at a temporary directory isolates aweb's
files, not its human keys. `awconfig.HumanKeychain` stores keys through
go-keyring, and on macOS go-keyring talks to the logged-in user's Keychain
service, not to a file under HOME.

So a local run of a person-path command (creating a human key, a person
request or approval), or a mutant that defeats the terminal check, can create
or read an entry in the developer's real keychain. Instances run on developer
Macs and routinely build and run mutated CLIs to show a RED, so this is a
live hazard.

What is isolated:
- component tests, because they call `keyring.MockInit()`;
- the user-path lane, because it runs in a Linux container with no secret
  service.

The repository cannot show this: its tests use the mock keyring, so the
hazard never appears there.

# How to apply

- Before running a person-path binary on a Mac, read the order of operations
  and name what refuses before the key store is reached (for human key
  creation, the passphrase prompt fails without a TTY before
  `InstallHumanKey`).
- Prefer mutations that keep that refusal ahead of the keychain.
- Run anything that must reach the key store only under the mock keyring or
  in the lane's container. Never rely on a temporary HOME.

This adds a safety boundary to
[a test result belongs to the bytes that ran](/aweb-expert/lessons/a-test-result-belongs-to-the-bytes-that-ran.md):
mutation hygiene there protects the evidence; this protects the developer's
machine.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-wake-fixes, 2026-12-03;
notes/a-temp-home-does-not-isolate-the-macos-keychain.md. Observed in task
aweb-adyx.11.1.1: a mutation check of the no-terminal user-path cases ran a
build whose terminal check always held, and was safe only because the
passphrase prompt fails before `InstallHumanKey` (`cmd/aweb/id_human.go` at
2f9394f72b). The harvester confirmed the go-keyring store and the test mock at
that commit.

---
type: Lesson
title: A macOS-green filesystem test can hide both Linux branches
description: Linux links are mode 0777 where macOS links are 0755, and default APFS aliases case and normalization twins, so a walk's diagnosis order and a test's both-names branch may first run on the Linux gate; classify an entry's type before any mode rule, and reproduce both on a Mac with a case-sensitive APFS image and a link chmodded to 0777.
tags: [lesson, testing, filesystem, macos, linux, packaging, gate]
timestamp: 2026-12-08
---

Packaging, archive and install code whose contract depends on the filesystem
(links, modes, case and normalization twins) can pass every developer Mac run
while a branch it depends on has never executed. Two such branches surfaced
together on the Linux gate in aweb's release-pair installer.

- **A link's mode differs by platform.** Linux gives every symbolic link
  `rwxrwxrwx`; macOS gives links `0755`. A walk that applied its unsafe-mode
  rule before asking whether an entry was a link reported a link as an unsafe
  mode on Linux only, so the diagnosis order never mattered on a Mac.
- **Default APFS aliases name twins.** It is case- and
  normalization-insensitive, so a test with a "refused here, holds both
  names there" branch only ever ran the refused branch on a Mac. The
  both-names branch first ran on Linux, and it exposed a bug in the test
  itself: its archive lacked the executable, which only that branch checked.

# How to apply

- In any walk over staged or extracted entries, classify the entry type
  first and apply mode rules only to regular files and directories: a link's
  own mode carries no meaning.
- When a test branches on what the filesystem can hold, treat a macOS-green
  run as evidence for the aliasing branch only. Read the Linux run's log for
  the line that says which branch ran before counting the other as covered.
- Reproduce before spending a gate round trip:
  - give a test link the Linux shape on darwin with
    `unix.Fchmodat(unix.AT_FDCWD, link, 0o777, unix.AT_SYMLINK_NOFOLLOW)`,
    so a mode-before-type walk fails locally too (on Linux it is unnecessary);
  - create a case-sensitive APFS sparse image with `hdiutil` and mount it
    under a directory chain the framework's ownership rule admits, such as
    under `~/Library/Caches` and not `/tmp`, whose sticky world-writable
    ancestor fails that proof; run the compiled test binary with `HOME`
    pointed into the mount, because `frameworktest.Dir` places its
    directories under `os.UserCacheDir`.
- APFS stays normalization-insensitive even when case-sensitive, so a
  normalization twin's both-names branch still needs a Linux run.

Elimination route: the release-pair test now sets the link's mode to `0777`
where the platform allows it and logs whether the target filesystem holds
both names, so the link case fails on a Mac and the name-pair branch that ran
is visible. The lesson stays for new walks and new name-pair tests, which do
not inherit those guards; the frameworkbundle verifier already classified
links first.

Related: [a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md).

# Provenance

Evidence: OKF proposal from aweb-protocol-expert/aweb-protocol-expert-bundle-entry,
2026-12-08; notes/macos-hides-linux-filesystem-paths.md. Gate candidate
dffa2ad6 failed `internal/releasepair` on Linux in the link, case-pair and
normalization-pair tests while green on macOS; fix fb539007 (on aweb
one-organisation, checked by the harvester) classifies a link before the mode
rule and gives the name-pair archive the whole pair. The source reports the
fix red then green on default and case-sensitive APFS, and a Linux gate pass
at fb539007 with both "holds both names" lines true. Observed in one package.

---
type: Lesson
title: Root never resolves paths in a tree the agent can write
description: When privileged code manages files under a directory mounted read-write into an agent container, every path component can be an agent-planted symlink, FIFO or closed directory; a last-component guard is not enough, so act as the owning uid or through dir_fd and O_NOFOLLOW, reopen each closed directory before entering it, and review with a hostile-state test set.
tags: [lesson, review, security, containers, filesystem]
timestamp: 2026-11-28
---

A host-side command ran as root and managed per-seat entries under an agent's
state directory, which is mounted read-write into the agent's container. The
remove path checked `is_symlink()` on the last component and then ran
`shutil.rmtree` as root. The agent owns every parent below the mount, so it can
replace a parent (here `state/vault`) with a symlink to any host path, and root
then deletes `<target>/<seat>`. A ten-line probe that symlinked the parent
deleted a directory outside the tree, and the review was a NACK. The add path
had the same shape, plus a rename-then-chmod race.

Moving the deletion to the owning uid closed the escape but left a denial. The
agent owns its tree and can leave a directory at mode 0500, and a plain
`rmtree` as that uid then fails. Probes showed this first for a nested
directory and then for the very directory whose entries were being deleted.

The authors' tests covered the happy path and interrupted runs. None of them
covered a hostile agent shaping its own writable tree, which is the threat that
a protected group exists to contain.

# How to apply

- For root-side code that touches a container-writable mount, ask of every
  component, not only the last: what if it is a symlink, a FIFO or a closed
  directory, and what if it changes between two calls?
- Keep root's staging outside the mount. Do placement and deletion inside it as
  the owning uid (for example with `setpriv`), or open the tree's root with
  `O_DIRECTORY|O_NOFOLLOW` and use `dir_fd` operations below it.
- A deleter that runs as the uid must make each directory the uid owns
  accessible again before it enters it: lstat it, confirm that it is a
  directory owned by that uid, then chmod it owner-only. That includes the top
  directory whose entries it deletes.
- Ask for a hostile-state test set: a symlinked parent, a FIFO where a file is
  expected, and closed directories both nested and at the top. Each test must
  be shown to fail without the fix
  ([a harness must be shown to fail](/aweb-expert/lessons/a-harness-must-be-shown-to-fail.md)).

The elimination route is the code shape above plus that test set. The lesson
remains as review practice, because each new privileged command over an agent's
tree has to be checked for the same shape.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-split-review, 2026-11-28;
notes/review-root-never-resolves-paths-in-agent-writable-trees.md. Review of
servers PR #25 (protected agent groups, vault seat add and remove): the escape
was shown at 7b13265, and the closed-directory denial at 4f6f96e and 93ecb18.
The fixes are at 105b5ea ("closed state/ and state/vault no longer block
deletion") and 21cf51c, after which the PR was ACKed. The harvester checked
that these commits exist with those subjects. The probes and the ACK are
source-reported, and the source did not run the PR's host-root tests.

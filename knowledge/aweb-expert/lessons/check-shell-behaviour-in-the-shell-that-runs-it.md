---
type: Lesson
title: Check shell behaviour in the shell that runs it
description: On the Mac, agent sessions run zsh while CI, the Makefiles and the scripts run bash or sh, so a check of expansion or quoting done in the session shell proves nothing about the script; check under `bash -c` (or the shell the shebang or make names), brace `${var}` before a colon, and quote globs and backtick-bearing heredocs.
tags: [lesson, environment, macos, shell, verification]
timestamp: 2026-11-25
---

Agent sessions on the Mac run zsh. The repository's CI, Makefile recipes and
scripts run under bash or sh. The two shells expand the same text differently,
so an expansion or quoting check run in the interactive session shell can give
a confidently wrong answer about the script. Within one session, from
2026-11-23 to 2026-11-25, this produced several wrong commands and one false
check:

- `${key_files:+--env "..."}`, unquoted, gave one word in zsh and two words in
  bash. zsh does not word-split unquoted parameter expansions by default.
- `"$S:..."` broke a path: in zsh, `$var:r`, `$var:h` and similar suffixes are
  history modifiers, even inside double quotes, while bash keeps the colon
  and the following text literally.
- An unquoted `--include=*.py` errored in zsh (`no matches found`). bash
  passes an unmatched glob through unchanged.
- An unquoted heredoc ran its backticked text as command substitution. That
  happens in both shells; the heredoc needed a quoted delimiter.

# How to apply

- Check a recipe's or script's expansion with `bash -c '...'`, or with the
  shell its shebang or `make` names, never by typing it into the session.
- Write `${var}` with braces whenever a `:` follows the name.
- Quote globs that are arguments, for example `--include='*.py'`.
- Use `<<'EOF'` for any heredoc whose text contains backticks or `$` that must
  stay literal.

Static linting of the committed script (for example shellcheck) does not
remove this lesson: the failure is in the check an agent runs by hand, which
no linter sees.

Related: [never kill by pattern on a shared host](/aweb-expert/lessons/never-pattern-kill-on-a-shared-host.md)
records another macOS shell-tool behaviour that differs from what an agent
expects.

# Provenance

Evidence: OKF proposal from aweb-expert/aweb-expert-naapp-folio-links, 2026-11-25; notes/2026-11-25-shell-checks-in-the-shell-that-runs.md.
The note backs the first three cases; the heredoc case rests on the proposal
alone. The harvester reproduced the first three cases with zsh and bash on
2026-11-28.

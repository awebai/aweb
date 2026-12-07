#!/bin/bash
# oats.sh <OLD|IMPL> <args…>: one kernel's CLI in the evidence deployment, isolated (private HOME, OATS home,
# remote cache, tmux directory; env -i). OLD: the published 0.70.8. IMPL: an export of the handed-back head whose
# package.json version is set to 0.71.0-0 in the export only (never committed), so aweb.core's floor admits it.
P=$(cd "$(dirname "$0")" && pwd); H=<developer-home>
case "$1" in OLD) CLI=$H/evidence/kernel-0.70.8/node_modules/@awebai/oats/bin/oats.mjs ;; IMPL) CLI=$P/kernel/framework/bin/oats.mjs ;; *) echo "kernel?" >&2; exit 2 ;; esac
shift
NODE_DIR=$(dirname "$(command -v node)"); GIT_DIR=$(dirname "$(command -v git)"); TMUX_DIR=$(dirname "$(command -v tmux)")
cd "$P/dep" && exec env -i \
  HOME="$P/home" OATS_HOME_DIR="$P/oats-home" OATS_REMOTE_CACHE="$P/cache" \
  TMUX_TMPDIR="$P/t" OATS_TMUX_SESSION=none-impl PI_AGENTS_TMUX_SESSION=none-impl OATS_TEST_LOGIN_SHELL="$P/no-login-shell/bash" NODE_OPTIONS="--require=$P/hooklog.cjs" \
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$P/gitconfig" GIT_TERMINAL_PROMPT=0 \
  PATH="$P/bin:$NODE_DIR:$GIT_DIR:$TMUX_DIR:/usr/bin:/bin:/usr/sbin" LANG=C.UTF-8 TERM=xterm-256color \
  node "$CLI" "$@"

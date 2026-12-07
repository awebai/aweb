#!/bin/bash
# oats.sh <OLD|B31|CAND> [--sa] <args…>: one kernel's CLI in the evidence deployment (--sa: the standalone one); the catalog override is $CATALOG, else catalog.json,
# isolated: private HOME, OATS home, remote cache and tmux directory; env -i.
P=$(cd "$(dirname "$0")" && pwd); H=<developer-home>
case "$1" in OLD) CLI=$H/evidence/kernel-0.70.8/node_modules/@awebai/oats/bin/oats.mjs ;; B31) CLI=$P/kernel-b31/framework/bin/oats.mjs ;; CAND) CLI=$P/kernel/framework/bin/oats.mjs ;; *) echo "kernel?" >&2; exit 2 ;; esac
shift; DEP=$P/dep; CAT=${CATALOG:-$P/catalog.json}; if [ "$1" = "--sa" ]; then DEP=$P/dep-sa; shift; fi
NODE_DIR=$(dirname "$(command -v node)"); GIT_DIR=$(dirname "$(command -v git)"); TMUX_DIR=$(dirname "$(command -v tmux)")
cd "$DEP" && exec env -i \
  HOME="$P/home" OATS_HOME_DIR="$P/oats-home" OATS_REMOTE_CACHE="$P/cache" ${CAT:+OATS_PACKAGE_CATALOG="$CAT"} \
  TMUX_TMPDIR="$P/t" OATS_TMUX_SESSION=none-rpe PI_AGENTS_TMUX_SESSION=none-rpe OATS_TEST_LOGIN_SHELL="$P/no-login-shell/bash" \
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$P/gitconfig" GIT_TERMINAL_PROMPT=0 \
  PATH="$P/bin:$NODE_DIR:$GIT_DIR:$TMUX_DIR:/usr/bin:/bin:/usr/sbin" LANG=C.UTF-8 TERM=xterm-256color \
  node "$CLI" "$@"

#!/bin/bash
# oats.sh <OLD|K414|NEW> <args…>: run one kernel's CLI in the probe deployment, isolated.
P=$(cd "$(dirname "$0")" && pwd); H=<developer-home>
case "$1" in OLD) CLI=$H/evidence/kernel-0.70.8/node_modules/@awebai/oats/bin/oats.mjs ;; K414) CLI=$H/work/framework/bin/oats.mjs ;; NEW) CLI=$H/.work-aweb-core-probe/framework/bin/oats.mjs ;; B38) CLI=<scratch>/kernel-b3838fd3/framework/bin/oats.mjs ;; E2E) CLI=<scratch>/kernel-2e20d275/framework/bin/oats.mjs ;; *) echo "kernel?" >&2; exit 2 ;; esac
shift
NODE_DIR=$(dirname "$(command -v node)"); GIT_DIR=$(dirname "$(command -v git)"); TMUX_DIR=$(dirname "$(command -v tmux)")
cd "$P/dep" && exec env -i \
  HOME="$P/home" OATS_HOME_DIR="$P/oats-home" OATS_REMOTE_CACHE="$P/cache" \
  TMUX_TMPDIR="$(cat "$P/tmux-path")" OATS_TMUX_SESSION=none-probe PI_AGENTS_TMUX_SESSION=none-probe OATS_TEST_LOGIN_SHELL="$P/no-login-shell/bash" NODE_OPTIONS="--require=$P/hooklog.cjs" \
  ${OATS_PACKAGE_CATALOG:+OATS_PACKAGE_CATALOG="$OATS_PACKAGE_CATALOG"} GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$P/gitconfig" GIT_TERMINAL_PROMPT=0 \
  PATH="$P/bin:$NODE_DIR:$GIT_DIR:$TMUX_DIR:/usr/bin:/bin:/usr/sbin" LANG=C.UTF-8 TERM=xterm-256color \
  node "$CLI" "$@"

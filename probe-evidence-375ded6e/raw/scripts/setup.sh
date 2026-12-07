#!/bin/bash
# Probe scratch (aweb.core shape II): one framework package repository with five tags, a workspace
# member with the probe's souls, a deployment. Private HOME, OATS_HOME_DIR, TMUX_TMPDIR, remote cache.
set -euo pipefail
P=$(cd "$(dirname "$0")" && pwd)
H=<developer-home>
W=$H/work                       # the #414 checkout (4ec836e5)
X=$H/.work-aweb-core-probe      # the probe branch
PRE=1fcc3d2fb6825080cec39c0bca345c43231a4dc2   # before #414: oats.core 2.17.0, no workBriefing
P0=4ec836e5eabca463b1f7953370deb545aac80369    # #414 landed: oats.core 3.0.0 with the briefing
P1=$(git -C "$X" rev-parse HEAD)               # the probe: aweb.core + the oats.core copy, 3.1.0
G="git -c user.name=probe -c user.email=probe@example.invalid -c init.defaultBranch=main -c maintenance.auto=false"
rm -rf "$P/remotes" "$P/seed-fw" "$P/seed-ws" "$P/dep" "$P/home" "$P/oats-home" "$P/cache" "$P/tmux" "$P/bin"
mkdir -p "$P/remotes" "$P/home" "$P/oats-home" "$P/cache" "$P/bin" "$P/tmux"; chmod 700 "$P/tmux"
FW=$P/remotes/fw.git
$G init -q --bare "$FW"; $G -C "$FW" config uploadpack.allowFilter true; $G -C "$FW" config uploadpack.allowAnySHA1InWant true
$G clone -q "$FW" "$P/seed-fw" 2>/dev/null
pkg() { # pkg <repo> <oid> <tag> [edit-cmd]
  rm -rf "$P/seed-fw/oats-package"; mkdir -p "$P/seed-fw/oats-package"
  git -C "$1" archive "$2:framework/oats-package" | tar -x -C "$P/seed-fw/oats-package"
  [ -n "${4:-}" ] && (cd "$P/seed-fw/oats-package" && eval "$4")
  $G -C "$P/seed-fw" add -A; $G -C "$P/seed-fw" commit -qm "oats-package $3 from $2" --allow-empty; $G -C "$P/seed-fw" tag "$3"
  echo "tag $3: from $2 (source tree $(git -C "$1" rev-parse "$2:framework/oats-package")), package tree $(git -C "$P/seed-fw" rev-parse HEAD:oats-package), commit $(git -C "$P/seed-fw" rev-parse HEAD)${4:+, edited: $4}"
}
pkg "$W" "$PRE" v1.32.0
pkg "$W" "$PRE" v1.32.9 "sed -i '' 's/\"version\": \"[0-9.]*\"/\"version\": \"9.9.9\"/' capabilities/oats-setup/oats.json"
pkg "$W" "$P0" v1.32.10
pkg "$X" "$P1" v1.33.0
pkg "$X" "$P1" v1.33.1 "sed -i '' 's/\"version\": \"3.1.0\"/\"version\": \"3.1.1\"/' capabilities/aweb-core/oats.json capabilities/oats-core/oats.json"
$G -C "$P/seed-fw" push -q origin HEAD:main --tags
WS=$P/remotes/ws.git
$G init -q --bare "$WS"; $G -C "$WS" config uploadpack.allowFilter true; $G -C "$WS" config uploadpack.allowAnySHA1InWant true
WSREF="file://$WS"
$G clone -q "$WS" "$P/seed-ws" 2>/dev/null
soul() { # soul <name> <capabilities-yaml-lines>
  mkdir -p "$P/seed-ws/souls/$1"
  { printf 'schemaVersion: 2\nname: %s\ndescription: Probe soul %s.\nwork: directory\n' "$1" "$1"; [ -n "$2" ] && printf 'capabilities:\n%s\n' "$2"; } > "$P/seed-ws/souls/$1/soul.yaml"
  printf '# Probe soul %s\n' "$1" > "$P/seed-ws/souls/$1/AGENTS.md"; ln -sf AGENTS.md "$P/seed-ws/souls/$1/CLAUDE.md"
}
soul dev ""
soul names-aweb "  aweb.core: { from: package }"
soul names-oats "  oats.core: { from: package }"
soul off-oats "  oats.core: off"
soul both-ids "$(printf '  oats.core: { from: package }\n  aweb.core: { from: package }')"
soul with-setup "  oats.setup: { from: package }"
printf 'schemaVersion: 2\nworkspace: %s\n' "$WSREF" > "$P/seed-ws/oats-membership.yaml"
echo "$FW" > "$P/fw-path"
"$P/ws.sh" v1.33.0 "    oats.core: { from: package }" init
mkdir -p "$P/dep/agents"; $G clone -q "$WS" "$P/dep/ws" 2>/dev/null
printf 'schemaVersion: 2\nworkspace: %s\n' "$WSREF" > "$P/dep/oats-local.yaml"
for h in claude pi codex; do printf '#!/bin/sh\nexit 0\n' > "$P/bin/$h"; chmod +x "$P/bin/$h"; done
printf '[user]\n\tname = probe\n\temail = probe@example.invalid\n[maintenance]\n\tauto = false\n' > "$P/gitconfig"
echo "setup done: PRE $PRE P0 $P0 P1 $P1"

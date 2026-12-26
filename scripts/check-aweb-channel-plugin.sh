#!/usr/bin/env bash
# aweb's channels for the harnesses that load one are built into the aweb.messaging capability,
# which carries them to every agent's home: Claude Code's plugin is packages/channel-standing and
# pi's extension is packages/pi-standing. Fail when a committed copy differs from a fresh build
# (make test-channel-standing and make test-pi-standing each build theirs, then check it).
#   [<package>]          check the committed copies of every package, or of that one
#   --write [<package>]  replace them (the plugin's dist/ is committed: git add -f)
set -euo pipefail
mode=check
if [ "${1:-}" = --write ]; then mode=write; shift; fi
only="${1:-}"
case "$only" in ""|channel-standing|pi-standing) ;; *) echo "usage: $0 [--write] [channel-standing|pi-standing]" >&2; exit 2 ;; esac
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CAPABILITY="$ROOT/framework/oats-package/capabilities/aweb-messaging"
# Each row: the package, the file there, and where the capability keeps it.
COPIES=(
  "channel-standing .claude-plugin/plugin.json plugin/.claude-plugin/plugin.json"
  "channel-standing .mcp.json plugin/.mcp.json"
  "channel-standing dist/index.js plugin/dist/index.js"
  "channel-standing hooks/hooks.json plugin/hooks/hooks.json"
  "channel-standing hooks/mark-read.mjs plugin/hooks/mark-read.mjs"
  "channel-standing hooks/session-start.json plugin/hooks/session-start.json"
  "pi-standing dist/index.js pi-extension/index.js"
)
for row in "${COPIES[@]}"; do
  read -r package file to <<<"$row"
  [ -z "$only" ] || [ "$package" = "$only" ] || continue
  from="$ROOT/packages/$package/$file"
  to="$CAPABILITY/$to"
  if [ "$mode" = write ]; then mkdir -p "$(dirname "$to")"; install -m 644 "$from" "$to"
  else cmp "$from" "$to" || { echo "aweb's channel in the capability is stale; build packages/$package and run scripts/check-aweb-channel-plugin.sh --write $package" >&2; exit 1; }
  fi
done

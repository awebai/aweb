#!/usr/bin/env bash
# aweb's Claude Code channel plugin is packages/channel-standing, built into the aweb.messaging
# capability, which carries it to every agent's home. Fail when the committed copy differs from a
# fresh build (make test-channel-standing builds it first).
#   (no args)  check the committed copy
#   --write    replace it (its dist/ is committed: git add -f)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FROM="$ROOT/packages/channel-standing"
TO="$ROOT/framework/oats-package/capabilities/aweb-messaging/plugin"
FILES=(.claude-plugin/plugin.json .mcp.json dist/index.js hooks/hooks.json hooks/mark-read.mjs hooks/session-start.json)
for file in "${FILES[@]}"; do
  case "${1:-}" in
    --write) mkdir -p "$(dirname "$TO/$file")"; install -m 644 "$FROM/$file" "$TO/$file" ;;
    "") cmp "$FROM/$file" "$TO/$file" || { echo "aweb's channel plugin is stale; build packages/channel-standing and run scripts/check-aweb-channel-plugin.sh --write" >&2; exit 1; } ;;
    *) echo "usage: $0 [--write]" >&2; exit 2 ;;
  esac
done

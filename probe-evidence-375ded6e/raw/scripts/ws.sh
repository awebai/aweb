#!/bin/bash
# ws.sh <tag> <defaults.capabilities yaml lines> [init]: write the workspace file (oats.framework pinned at <tag>), commit, push.
set -euo pipefail
P=$(cd "$(dirname "$0")" && pwd); FW=$(cat "$P/fw-path")
G="git -c user.name=probe -c user.email=probe@example.invalid -c maintenance.auto=false"
cat > "$P/seed-ws/oats-workspace.yaml" <<YAML
schemaVersion: 2
name: probe
members:
  - file://$P/remotes/ws.git
teams:
  global:
    description: Probe team
packages:
  oats.framework: git:$FW@$1
defaults:
  capabilities:
$2
  knowledge: none
  messaging: none
  tasks: none
YAML
$G -C "$P/seed-ws" add -A; $G -C "$P/seed-ws" commit -qm "workspace: oats.framework@$1" --allow-empty; $G -C "$P/seed-ws" push -q origin HEAD:main

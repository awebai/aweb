#!/bin/bash
# ws.sh <tag> <defaults.capabilities yaml lines>: write the workspace file (oats.framework pinned at <tag>), commit, push.
set -euo pipefail
P=$(cd "$(dirname "$0")" && pwd)
G="git -c user.name=evidence -c user.email=evidence@example.invalid -c maintenance.auto=false"
cat > "$P/seed-ws/oats-workspace.yaml" <<YAML
schemaVersion: 2
name: evidence
members:
  - file://$P/remotes/ws.git
teams:
  global:
    description: Evidence team
packages:
  oats.framework: git:$P/remotes/fw.git@$1
defaults:
  capabilities:
$2
  knowledge: none
  messaging: none
  tasks: none
YAML
$G -C "$P/seed-ws" add -A; $G -C "$P/seed-ws" commit -qm "workspace: oats.framework@$1" --allow-empty; $G -C "$P/seed-ws" push -q origin HEAD:main

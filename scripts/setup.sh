#!/bin/bash
# setup.sh <head>: the evidence scratch for the implementation at <head>. A framework package repository with
# two tags: v1.32.10, the prior package (one-organisation at 4ec836e5: oats.core 3.0.0), and v1.33.0, the
# package at <head> (aweb.core 3.1.0, floor >=0.71.0-0, and its oats.core 3.1.0 copy). A workspace member with
# one soul, a deployment, and the IMPL kernel: <head>'s framework/, exported, its version set to 0.71.0-0.
set -euo pipefail
P=$(cd "$(dirname "$0")" && pwd)
H=<developer-home>
X=$H/.work-aweb-core-id
HEAD=$(git -C "$X" rev-parse "$1"); PRIOR=4ec836e5eabca463b1f7953370deb545aac80369
G="git -c user.name=evidence -c user.email=evidence@example.invalid -c init.defaultBranch=main -c maintenance.auto=false"
rm -rf "$P/remotes" "$P/seed-fw" "$P/seed-ws" "$P/dep" "$P/home" "$P/oats-home" "$P/cache" "$P/t" "$P/bin" "$P/kernel"
mkdir -p "$P/remotes" "$P/home" "$P/oats-home" "$P/cache" "$P/bin" "$P/t" "$P/kernel"; chmod 700 "$P/t"
git -C "$X" archive "$HEAD" framework | tar -x -C "$P/kernel"
ln -s "$X/framework/node_modules" "$P/kernel/framework/node_modules"   # its dependencies (yaml), as installed by npm ci
node -e 'const f=process.argv[1], fs=require("fs"), j=JSON.parse(fs.readFileSync(f,"utf8")); j.version="0.71.0-0"; fs.writeFileSync(f, JSON.stringify(j,null,2)+"\n")' "$P/kernel/framework/package.json"
FW=$P/remotes/fw.git
$G init -q --bare "$FW"; $G -C "$FW" config uploadpack.allowFilter true; $G -C "$FW" config uploadpack.allowAnySHA1InWant true
$G clone -q "$FW" "$P/seed-fw" 2>/dev/null
pkg() { # pkg <oid> <tag>
  rm -rf "$P/seed-fw/oats-package"; mkdir -p "$P/seed-fw/oats-package"
  git -C "$X" archive "$1:framework/oats-package" | tar -x -C "$P/seed-fw/oats-package"
  $G -C "$P/seed-fw" add -A; $G -C "$P/seed-fw" commit -qm "oats-package $2 from $1" --allow-empty; $G -C "$P/seed-fw" tag "$2"
  echo "tag $2: from $1 (source tree $(git -C "$X" rev-parse "$1:framework/oats-package")), package commit $(git -C "$P/seed-fw" rev-parse HEAD)"
}
pkg "$PRIOR" v1.32.10
pkg "$HEAD" v1.33.0
$G -C "$P/seed-fw" push -q origin HEAD:main --tags
WS=$P/remotes/ws.git
$G init -q --bare "$WS"; $G -C "$WS" config uploadpack.allowFilter true; $G -C "$WS" config uploadpack.allowAnySHA1InWant true
$G clone -q "$WS" "$P/seed-ws" 2>/dev/null
mkdir -p "$P/seed-ws/souls/dev"
printf 'schemaVersion: 2\nname: dev\ndescription: Evidence soul dev.\nwork: directory\n' > "$P/seed-ws/souls/dev/soul.yaml"
printf '# Evidence soul dev\n' > "$P/seed-ws/souls/dev/AGENTS.md"; ln -sf AGENTS.md "$P/seed-ws/souls/dev/CLAUDE.md"
mkdir -p "$P/seed-ws/souls/with-setup"
printf 'schemaVersion: 2\nname: with-setup\ndescription: Evidence soul with oats.setup.\nwork: directory\ncapabilities:\n  oats.setup: { from: package }\n' > "$P/seed-ws/souls/with-setup/soul.yaml"
printf '# Evidence soul with-setup\n' > "$P/seed-ws/souls/with-setup/AGENTS.md"; ln -sf AGENTS.md "$P/seed-ws/souls/with-setup/CLAUDE.md"
printf 'schemaVersion: 2\nworkspace: file://%s\n' "$WS" > "$P/seed-ws/oats-membership.yaml"
"$P/ws.sh" v1.33.0 "    aweb.core: { from: package }"
mkdir -p "$P/dep/agents"
printf 'schemaVersion: 2\nworkspace: file://%s\nlaunch-configs:\n  claude: { harness: claude }\n' "$WS" > "$P/dep/oats-local.yaml"
for h in pi codex; do printf '#!/bin/sh\nexit 0\n' > "$P/bin/$h"; chmod +x "$P/bin/$h"; done
cat > "$P/bin/claude" <<'STUB'
#!/bin/sh
# stub harness: records the environment the pane gave it (what Claude Code would pass its hooks), then stays
# in the foreground until stopped.
node -e 'require("fs").writeFileSync(process.argv[1], JSON.stringify(process.env, null, 1))' "$HOME/harness-env.${OATS_INSTANCE:-unknown}.json" 2>/dev/null
exec sleep 3600
STUB
chmod +x "$P/bin/claude"
printf '[user]\n\tname = evidence\n\temail = evidence@example.invalid\n[maintenance]\n\tauto = false\n' > "$P/gitconfig"
echo "setup done: PRIOR $PRIOR HEAD $HEAD; IMPL kernel $(node "$P/kernel/framework/bin/oats.mjs" version 2>/dev/null | head -1)"

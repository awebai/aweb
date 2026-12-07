#!/bin/bash
# setup.sh <head>: the companion's evidence scratch. Kernels: OLD (published 0.70.8), B31 (an export of #417's
# 31100c63, its own 0.70.8), COMP (an export of <head>, its own version, unchanged). A framework package repository
# with v1.32.10 (one-organisation 4ec836e5's package: oats.core alone) and v1.33.0 (<head>'s own package). A member
# with souls and fixture capabilities, a deployment, and a catalog override for the standalone view.
set -euo pipefail
P=$(cd "$(dirname "$0")" && pwd)
H=<developer-home>
X=$H/.work-aweb-core-companion
HEAD=$(git -C "$X" rev-parse "$1"); PRIOR=4ec836e5eabca463b1f7953370deb545aac80369; B31=31100c63980a60cd28af2115d2760602fa71fcc1
G="git -c user.name=evidence -c user.email=evidence@example.invalid -c init.defaultBranch=main -c maintenance.auto=false"
rm -rf "$P/remotes" "$P/seed-fw" "$P/seed-ws" "$P/dep" "$P/dep-sa" "$P/home" "$P/oats-home" "$P/cache" "$P/t" "$P/bin" "$P/kernel" "$P/kernel-b31"
mkdir -p "$P/remotes" "$P/home" "$P/oats-home" "$P/cache" "$P/bin" "$P/t" "$P/kernel" "$P/kernel-b31"; chmod 700 "$P/t"
git -C "$X" archive "$HEAD" framework | tar -x -C "$P/kernel"; ln -s "$X/framework/node_modules" "$P/kernel/framework/node_modules"
git -C "$X" archive "$B31" framework | tar -x -C "$P/kernel-b31"; ln -s "$X/framework/node_modules" "$P/kernel-b31/framework/node_modules"
FW=$P/remotes/fw.git
$G init -q --bare "$FW"; $G -C "$FW" config uploadpack.allowFilter true; $G -C "$FW" config uploadpack.allowAnySHA1InWant true
$G clone -q "$FW" "$P/seed-fw" 2>/dev/null
pkg() { rm -rf "$P/seed-fw/oats-package"; mkdir -p "$P/seed-fw/oats-package"
  git -C "$X" archive "$1:framework/oats-package" | tar -x -C "$P/seed-fw/oats-package"
  $G -C "$P/seed-fw" add -A; $G -C "$P/seed-fw" commit -qm "oats-package $2 from $1" --allow-empty; $G -C "$P/seed-fw" tag "$2"
  echo "tag $2: from $1 (source tree $(git -C "$X" rev-parse "$1:framework/oats-package"))"; }
pkg "$PRIOR" v1.32.10
pkg "$HEAD" v1.33.0
$G -C "$P/seed-fw" push -q origin HEAD:main --tags
WS=$P/remotes/ws.git
$G init -q --bare "$WS"; $G -C "$WS" config uploadpack.allowFilter true; $G -C "$WS" config uploadpack.allowAnySHA1InWant true
$G clone -q "$WS" "$P/seed-ws" 2>/dev/null
soul() { mkdir -p "$P/seed-ws/souls/$1"; printf 'schemaVersion: 2\nname: %s\ndescription: Evidence soul %s.\nwork: directory\n%s' "$1" "$1" "$2" > "$P/seed-ws/souls/$1/soul.yaml"; printf '# Evidence soul %s\n' "$1" > "$P/seed-ws/souls/$1/AGENTS.md"; ln -sf AGENTS.md "$P/seed-ws/souls/$1/CLAUDE.md"; }
soul dev ""
soul names-aweb 'capabilities:\n  aweb.core: { from: package }\n'
soul names-oats 'capabilities:\n  oats.core: { from: package }\n'
soul layered 'capabilities:\n  acme.msg: { from: here }\n  acme.threads: { from: here }\nmessaging:\n  server: https://app.example.org/x\n'
soul prov 'capabilities:\n  oats.core: { from: package }\n  acme.fake: { from: here }\n  acme.msg: { from: here }\nmessaging:\n  server: https://app.example.org/x\n'
for f in "$P"/seed-ws/souls/*/soul.yaml; do printf "$(cat "$f")" > "$f"; done
# fixture capabilities: acme.msg fills the messaging layer (its server setting is a sandbox domain); acme.threads
# needs a messaging layer (requiresLayers); acme.fake is the kernel's test session provider.
F=$X/framework
mkdir -p "$P/seed-ws/capabilities/acme-msg" "$P/seed-ws/capabilities/acme-threads/injects" "$P/seed-ws/capabilities/acme-fake/bin"
node --input-type=module -e '
  const [F, root] = process.argv.slice(1);
  const { fakeManifest, fakeFiles } = await import(F + "/test/helpers/session-provider-fixture.mjs");
  const { REQUIRES_LAYERS_SINCE } = await import(F + "/lib/capability-contract.mjs");
  const { writeFileSync } = await import("node:fs");
  const w = (p, j) => writeFileSync(root + "/" + p, JSON.stringify(j, null, 2) + "\n");
  w("acme-msg/oats.json", { capability: "acme.msg", version: "0.0.1", description: "Evidence messaging layer.", compatibility: { oats: ">=0.24.0" }, layer: "messaging", settings: { server: { default: "" } }, sandboxDomains: [{ setting: "server" }] });
  w("acme-threads/oats.json", { capability: "acme.threads", version: "0.0.1", description: "Evidence capability that needs a messaging layer.", compatibility: { oats: process.env.THREADS_FLOOR || `>=${REQUIRES_LAYERS_SINCE}-0` }, requiresLayers: ["messaging"], inject: "injects/threads.md" });
  writeFileSync(root + "/acme-threads/injects/threads.md", "## Threads (evidence)\n");
  w("acme-fake/oats.json", { capability: "acme.fake", version: "0.0.1", description: "The kernel test fixture session provider (evidence).", compatibility: { oats: ">=0.24.0" }, ...fakeManifest() });
  for (const [f, text] of Object.entries(fakeFiles())) writeFileSync(root + "/acme-fake/" + f, text);
' "$F" "$P/seed-ws/capabilities"
printf 'schemaVersion: 2\nworkspace: file://%s\n' "$WS" > "$P/seed-ws/oats-membership.yaml"
"$P/ws.sh" v1.33.0 "    aweb.core: { from: package }"
mkdir -p "$P/dep/agents" "$P/dep-sa/agents"
printf 'schemaVersion: 2\nworkspace: file://%s\nlaunch-configs:\n  claude: { harness: claude }\n' "$WS" > "$P/dep/oats-local.yaml"
printf 'schemaVersion: 2\nworkspace: file://%s\nstandalone: file://%s\nlaunch-configs:\n  claude: { harness: claude }\n' "$WS" "$WS" > "$P/dep-sa/oats-local.yaml"
node -e '
  const fs=require("fs"), [out, fw, bundled] = process.argv.slice(1); const b = JSON.parse(fs.readFileSync(bundled, "utf8"));
  const pkgOf = (v) => typeof v === "string" ? v : v?.package; const caps = Object.fromEntries(Object.entries(b.capabilities).filter(([, v]) => pkgOf(v) === "oats.framework"));
  fs.writeFileSync(out, JSON.stringify({ policy: b.policy, packages: { "oats.framework": { url: fw, ref: "v1.33.0", path: "oats-package" } }, capabilities: caps }, null, 2));
' "$P/catalog-own.json" "$FW" "$F/package-catalog.json"
for h in pi codex; do printf '#!/bin/sh\nexit 0\n' > "$P/bin/$h"; chmod +x "$P/bin/$h"; done
printf '#!/bin/sh\nexec sleep 3600\n' > "$P/bin/claude"; chmod +x "$P/bin/claude"
printf '[user]\n\tname = evidence\n\temail = evidence@example.invalid\n[maintenance]\n\tauto = false\n' > "$P/gitconfig"
echo "setup done: PRIOR $PRIOR B31 $B31 HEAD $HEAD; COMP $(node "$P/kernel/framework/bin/oats.mjs" version | head -1); B31 $(node "$P/kernel-b31/framework/bin/oats.mjs" version | head -1)"

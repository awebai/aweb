#!/bin/bash
# setup.sh <head>: the release-prep candidate's evidence scratch. Kernels: OLD (published 0.70.8), B31 (an export
# of #417's 31100c63, its own 0.70.8), CAND (an export of <head>, unchanged: 0.71.0). The framework package comes
# from a DISPOSABLE local bare remote holding the aweb repository's commits as they are: <head> tagged
# framework/v1.33.0 and one-organisation's 4ec836e5 tagged framework/v1.32.0 (its manifest's version), path
# framework/oats-package. A catalog override (OATS_PACKAGE_CATALOG) is the shipped package-catalog.json of <head>
# with only oats.framework's url set to that remote, so a workspace pinning the bare version v1.33.0 resolves the
# shipped ref convention. A member with souls and fixture capabilities, a deployment, a standalone deployment.
set -euo pipefail
P=$(cd "$(dirname "$0")" && pwd)
H=<developer-home>
X=$H/.work-aweb-core-release-prep
HEAD=$(git -C "$X" rev-parse "$1"); PRIOR=4ec836e5eabca463b1f7953370deb545aac80369; B31=31100c63980a60cd28af2115d2760602fa71fcc1
G="git -c user.name=evidence -c user.email=evidence@example.invalid -c init.defaultBranch=main -c maintenance.auto=false"
rm -rf "$P/remotes" "$P/seed-ws" "$P/dep" "$P/dep-sa" "$P/home" "$P/oats-home" "$P/cache" "$P/t" "$P/bin" "$P/kernel" "$P/kernel-b31"
mkdir -p "$P/remotes" "$P/home" "$P/oats-home" "$P/cache" "$P/bin" "$P/t" "$P/kernel" "$P/kernel-b31"; chmod 700 "$P/t"
git -C "$X" archive "$HEAD" framework | tar -x -C "$P/kernel"; ln -s "$X/framework/node_modules" "$P/kernel/framework/node_modules"
git -C "$X" archive "$B31" framework | tar -x -C "$P/kernel-b31"; ln -s "$X/framework/node_modules" "$P/kernel-b31/framework/node_modules"
FW=$P/remotes/aweb.git
$G init -q --bare "$FW"; $G -C "$FW" config uploadpack.allowFilter true; $G -C "$FW" config uploadpack.allowAnySHA1InWant true
git -C "$X" -c maintenance.auto=false -c gc.auto=0 push -q "$FW" "$HEAD:refs/heads/main" "$PRIOR:refs/heads/prior"
$G -C "$FW" tag -a framework/v1.33.0 -m "oats.framework 1.33.0 (evidence)" "$HEAD"
$G -C "$FW" tag -a framework/v1.32.0 -m "oats.framework 1.32.0 (evidence: 4ec836e5's package)" "$PRIOR"
$G clone -q --mirror "$FW" "$P/remotes/aweb-untagged.git"; $G -C "$P/remotes/aweb-untagged.git" tag -d framework/v1.33.0 >/dev/null
echo "remote: framework/v1.33.0 -> $(git -C "$FW" rev-parse 'framework/v1.33.0^{commit}') (tag object $(git -C "$FW" rev-parse framework/v1.33.0)); framework/v1.32.0 -> $(git -C "$FW" rev-parse 'framework/v1.32.0^{commit}')"
WS=$P/remotes/ws.git
$G init -q --bare "$WS"; $G -C "$WS" config uploadpack.allowFilter true; $G -C "$WS" config uploadpack.allowAnySHA1InWant true
$G clone -q "$WS" "$P/seed-ws" 2>/dev/null
soul() { mkdir -p "$P/seed-ws/souls/$1"; printf 'schemaVersion: 2\nname: %s\ndescription: Evidence soul %s.\nwork: directory\n%b' "$1" "$1" "$2" > "$P/seed-ws/souls/$1/soul.yaml"; printf '# Evidence soul %s\n' "$1" > "$P/seed-ws/souls/$1/AGENTS.md"; ln -sf AGENTS.md "$P/seed-ws/souls/$1/CLAUDE.md"; }
soul dev ""
soul names-aweb 'capabilities:\n  aweb.core: { from: package }\n'
soul names-oats 'capabilities:\n  oats.core: { from: package }\n'
soul layered 'capabilities:\n  acme.msg: { from: here }\n  acme.threads: { from: here }\nmessaging:\n  server: https://app.example.org/x\n'
soul prov 'capabilities:\n  oats.core: { from: package }\n  acme.fake: { from: here }\n  acme.msg: { from: here }\nmessaging:\n  server: https://app.example.org/x\n'
F=$X/framework
mkdir -p "$P/seed-ws/capabilities/acme-msg" "$P/seed-ws/capabilities/acme-threads/injects" "$P/seed-ws/capabilities/acme-fake/bin"
node --input-type=module -e '
  const [F, root] = process.argv.slice(1);
  const { fakeManifest, fakeFiles } = await import(F + "/test/helpers/session-provider-fixture.mjs");
  const { REQUIRES_LAYERS_SINCE } = await import(F + "/lib/capability-contract.mjs");
  const { writeFileSync } = await import("node:fs");
  const w = (p, j) => writeFileSync(root + "/" + p, JSON.stringify(j, null, 2) + "\n");
  w("acme-msg/oats.json", { capability: "acme.msg", version: "0.0.1", description: "Evidence messaging layer.", compatibility: { oats: ">=0.24.0" }, layer: "messaging", settings: { server: { default: "" } }, sandboxDomains: [{ setting: "server" }] });
  w("acme-threads/oats.json", { capability: "acme.threads", version: "0.0.1", description: "Evidence capability that needs a messaging layer.", compatibility: { oats: `>=${REQUIRES_LAYERS_SINCE}` }, requiresLayers: ["messaging"], inject: "injects/threads.md" });
  writeFileSync(root + "/acme-threads/injects/threads.md", "## Threads (evidence)\n");
  w("acme-fake/oats.json", { capability: "acme.fake", version: "0.0.1", description: "The kernel test fixture session provider (evidence).", compatibility: { oats: ">=0.24.0" }, ...fakeManifest() });
  for (const [f, text] of Object.entries(fakeFiles())) writeFileSync(root + "/acme-fake/" + f, text);
' "$F" "$P/seed-ws/capabilities"
printf 'schemaVersion: 2\nworkspace: file://%s\n' "$WS" > "$P/seed-ws/oats-membership.yaml"
"$P/ws.sh" v1.33.0 "    aweb.core: { from: package }"
mkdir -p "$P/dep/agents" "$P/dep-sa/agents"
printf 'schemaVersion: 2\nworkspace: file://%s\nlaunch-configs:\n  claude: { harness: claude }\n' "$WS" > "$P/dep/oats-local.yaml"
printf 'schemaVersion: 2\nworkspace: file://%s\nstandalone: file://%s\nlaunch-configs:\n  claude: { harness: claude }\n' "$WS" "$WS" > "$P/dep-sa/oats-local.yaml"
mkcat() { node -e 'const fs=require("fs"),[out,url,shipped]=process.argv.slice(1); const c=JSON.parse(fs.readFileSync(shipped,"utf8")); c.packages["oats.framework"].url=url; fs.writeFileSync(out, JSON.stringify(c,null,2))' "$1" "$2" "$P/kernel/framework/package-catalog.json"; }
mkcat "$P/catalog.json" "$FW"; mkcat "$P/catalog-untagged.json" "$P/remotes/aweb-untagged.git"
for h in pi codex; do printf '#!/bin/sh\nexit 0\n' > "$P/bin/$h"; chmod +x "$P/bin/$h"; done
printf '#!/bin/sh\nexec sleep 3600\n' > "$P/bin/claude"; chmod +x "$P/bin/claude"
printf '[user]\n\tname = evidence\n\temail = evidence@example.invalid\n[maintenance]\n\tauto = false\n' > "$P/gitconfig"
echo "setup done: PRIOR $PRIOR B31 $B31 HEAD $HEAD; CAND $(node "$P/kernel/framework/bin/oats.mjs" version | head -1); B31 $(node "$P/kernel-b31/framework/bin/oats.mjs" version | head -1); catalog oats.framework $(node -p 'JSON.stringify(require(process.argv[1]).packages["oats.framework"])' "$P/catalog.json")"

#!/bin/bash
# setup3.sh: the RETURN's fixtures. The member gains acme.fake, the kernel's own test session provider
# (test/helpers/session-provider-fixture.mjs: fakeManifest, fakeFiles), and souls:
#   prov-dev        acme.fake + the workspace's core default
#   prov-mixed      acme.fake + oats.core from the member's own capability
#   aweb-off        aweb.core: off
#   member-aweb     aweb.core: { from: package }
set -euo pipefail
P=$(cd "$(dirname "$0")" && pwd); F=<developer-home>/.work-aweb-core-probe/framework
G="git -c user.name=probe -c user.email=probe@example.invalid -c maintenance.auto=false"
mkdir -p "$P/seed-ws/capabilities/acme-fake/bin"
node --input-type=module -e '
  const [F, root] = process.argv.slice(1);
  const { fakeManifest, fakeFiles } = await import(F + "/test/helpers/session-provider-fixture.mjs");
  const { writeFileSync } = await import("node:fs");
  writeFileSync(root + "/oats.json", JSON.stringify({ capability: "acme.fake", version: "0.0.1", description: "The kernel test fixture session provider (probe).", compatibility: { oats: ">=0.24.0" }, ...fakeManifest() }, null, 2) + "\n");
  for (const [f, text] of Object.entries(fakeFiles())) writeFileSync(root + "/" + f, text);
' "$F" "$P/seed-ws/capabilities/acme-fake"
KEY="local/$P/remotes/ws.git"
soul() { mkdir -p "$P/seed-ws/souls/$1"; printf 'schemaVersion: 2\nname: %s\ndescription: Probe soul %s.\nwork: directory\ncapabilities:\n%s\n' "$1" "$1" "$2" > "$P/seed-ws/souls/$1/soul.yaml"; printf '# Probe soul %s\n' "$1" > "$P/seed-ws/souls/$1/AGENTS.md"; ln -sf AGENTS.md "$P/seed-ws/souls/$1/CLAUDE.md"; }
soul prov-dev "  acme.fake: { from: here }"
soul prov-mixed "$(printf '  acme.fake: { from: here }\n  oats.core: { from: "%s" }' "$KEY")"
soul aweb-off "  aweb.core: off"
soul member-aweb "  aweb.core: { from: package }"
$G -C "$P/seed-ws" add -A; $G -C "$P/seed-ws" commit -qm "member: acme.fake provider; precedence souls"; $G -C "$P/seed-ws" push -q origin HEAD:main
echo "acme.fake: $(cd "$P/seed-ws/capabilities/acme-fake" && find . -type f | sort | tr '\n' ' ')"

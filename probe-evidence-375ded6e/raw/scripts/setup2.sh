#!/bin/bash
# setup2.sh: the round's fixtures, beside setup.sh's.
#  - old.git: P0's package tree under the id old.framework, tag v1.0.0; its oats-setup-expert soul also names
#    oats.core: { from: here } (a soul whose core comes from an older package).
#  - the member ws.git gains its own capability oats.core (P0's oats-core files) and the soul member-oats,
#    which names oats.core from that member.
#  - catalog-p1.json / catalog-p0.json: catalog overrides (OATS_PACKAGE_CATALOG) whose oats.framework is the
#    probe's package repository at v1.33.0 / v1.32.10, both with old.framework.
set -euo pipefail
P=$(cd "$(dirname "$0")" && pwd); H=<developer-home>
P0=4ec836e5eabca463b1f7953370deb545aac80369
G="git -c user.name=probe -c user.email=probe@example.invalid -c init.defaultBranch=main -c maintenance.auto=false"
rm -rf "$P/remotes/old.git" "$P/seed-old"
$G init -q --bare "$P/remotes/old.git"; $G -C "$P/remotes/old.git" config uploadpack.allowFilter true; $G -C "$P/remotes/old.git" config uploadpack.allowAnySHA1InWant true
$G clone -q "$P/remotes/old.git" "$P/seed-old" 2>/dev/null; mkdir -p "$P/seed-old/oats-package"
git -C "$H/work" archive "$P0:framework/oats-package" | tar -x -C "$P/seed-old/oats-package"
( cd "$P/seed-old/oats-package"
  sed -i '' 's/"package": "oats.framework"/"package": "old.framework"/; s/"version": "[0-9.]*"/"version": "1.0.0"/' oats-package.json
  printf '  oats.core: { from: here }\n' >> souls/oats-setup-expert/soul.yaml )
$G -C "$P/seed-old" add -A; $G -C "$P/seed-old" commit -qm "old.framework: P0's package under another id"; $G -C "$P/seed-old" tag v1.0.0; $G -C "$P/seed-old" push -q origin HEAD:main --tags
echo "old.framework v1.0.0: package tree $(git -C "$P/seed-old" rev-parse HEAD:oats-package), commit $(git -C "$P/seed-old" rev-parse HEAD); P0 tree $(git -C "$H/work" rev-parse $P0:framework/oats-package)"
rm -rf "$P/seed-ws/capabilities/oats-core"; mkdir -p "$P/seed-ws/capabilities"
git -C "$H/work" archive "$P0:framework/oats-package/capabilities/oats-core" | (mkdir -p "$P/seed-ws/capabilities/oats-core" && tar -x -C "$P/seed-ws/capabilities/oats-core")
mkdir -p "$P/seed-ws/souls/member-oats"
printf 'schemaVersion: 2\nname: member-oats\ndescription: Names oats.core from the member.\nwork: directory\ncapabilities:\n  oats.core: { from: "local/%s/remotes/ws.git" }\n' "$P" > "$P/seed-ws/souls/member-oats/soul.yaml"
printf '# Probe soul member-oats\n' > "$P/seed-ws/souls/member-oats/AGENTS.md"; ln -sf AGENTS.md "$P/seed-ws/souls/member-oats/CLAUDE.md"
$G -C "$P/seed-ws" add -A; $G -C "$P/seed-ws" commit -qm "member: its own oats.core; soul member-oats"; $G -C "$P/seed-ws" push -q origin HEAD:main
for v in p1:v1.33.0 p0:v1.32.10; do n=${v%%:*}; ref=${v##*:}
  node -e '
    const fs=require("fs"), [out, fw, old, ref, bundled] = process.argv.slice(1);
    const b = JSON.parse(fs.readFileSync(bundled, "utf8"));
    const pkgOf = (v) => typeof v === "string" ? v : v?.package; const caps = Object.fromEntries(Object.entries(b.capabilities).filter(([, v]) => pkgOf(v) === "oats.framework")); Object.assign(caps, { "aweb.core": "oats.framework", "oats.core": "oats.framework" });
    fs.writeFileSync(out, JSON.stringify({ policy: b.policy, packages: { "oats.framework": { url: fw, ref, path: "oats-package" }, "old.framework": { url: old, ref: "v1.0.0", path: "oats-package" } }, capabilities: caps }, null, 2));
  ' "$P/catalog-$n.json" "$P/remotes/fw.git" "$P/remotes/old.git" "$ref" "$H/.work-aweb-core-probe/framework/package-catalog.json"
done
echo "catalogs: $(ls "$P"/catalog-*.json | xargs -n1 basename | tr '\n' ' ')"

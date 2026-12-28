#!/usr/bin/env bash
# Build a disposable development release pair: the native aweb executable
# bound to its private framework bundle (docs/design/aweb-cli.md section
# 2.8.1), for this host's target or for --target GOOS/GOARCH. Not a release:
# nothing is tagged, published or uploaded.
#
#   scripts/build-aweb-dev-pair.sh --version VERSION [--target GOOS/GOARCH] --out DIR
#
# From the committed HEAD, with framework/ and cli/go clean:
#   1. framework/'s exact committed tree is exported outside the checkout and
#      its locked runtime closure installed (npm ci --omit=dev, no scripts) and checked;
#      In that export only, the package catalog's oats.framework entry gains
#      "pair": this commit, as "<component version>+<its first 12 digits>",
#      so what the pair takes from that package is its own revision;
#   2. Stage the framework and its managed resident custody companion,
#      then record the digest of the complete bundle;
#   3. aweb is built with the four framework fields stamped with -X;
#   4. the pair is archived, and the archive is installed once into DIR on
#      the same filesystem, which must digest to the stamped value;
#   5. aweb-release-pair, the installer, is built for the target beside the
#      archive, so the host that installs the pair runs the same installer.
# Step 4's archive and install run on this host, whatever the target.
# DIR must not exist, and its parent chain must pass the bundle ownership
# rule (owned by you or root, no group or other write), because step 4 runs
# the verifier's own walk. DIR/build-receipt.json binds the sources, the
# digest and the bytes of the executable and the archive.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

usage() { echo "usage: $0 --version VERSION [--target GOOS/GOARCH] --out DIR" >&2; exit 2; }
VERSION="" OUT="" TARGET=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="${2:-}"; shift 2 ;;
    --target) TARGET="${2-}"; [[ "$TARGET" =~ ^[a-z0-9]+/[a-z0-9]+$ ]] || { echo "--target must be GOOS/GOARCH, such as linux/amd64" >&2; exit 2; }; shift 2 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    *) usage ;;
  esac
done
[[ -n "$VERSION" && -n "$OUT" ]] || usage
[[ "$OUT" = /* ]] || { echo "--out must be an absolute path" >&2; exit 2; }
[[ ! -e "$OUT" ]] || { echo "$OUT already exists" >&2; exit 1; }

cd "$ROOT"
REVISION="$(git rev-parse --verify HEAD)"
if [[ -n "$(git status --porcelain -- framework cli/go scripts/framework-bundle.mjs scripts/build-aweb-dev-pair.sh scripts/e2e/installed/aegi17-custody)" ]]; then
  echo "framework/, cli/go or the packager has uncommitted changes; build from a committed tree" >&2
  exit 1
fi
TREE="$(git rev-parse --verify "HEAD:framework")"
if [[ -z "$TARGET" ]]; then
  TARGET="$(cd cli/go && go env GOOS)/$(cd cli/go && go env GOARCH)"
fi
GOOS="${TARGET%/*}" GOARCH="${TARGET#*/}"

mkdir "$OUT"
SRC="$OUT/source/framework"
mkdir -p "$SRC"
git archive "$TREE" | tar -x -C "$SRC"
(cd "$SRC" && npm ci --omit=dev --ignore-scripts --no-audit --no-fund >/dev/null && node scripts/check-installed-packages.mjs --omit=dev >/dev/null)
(cd "$SRC" && npm pack --dry-run --json --ignore-scripts 2>/dev/null) > "$OUT/source/pack.json"
# The pair's permanent foreground runs the bundled aweb.messaging hook
# (framework/lib/permanent-run-foreground.mjs), and so does each later start of
# a permanent agent (framework/lib/pair-hook.mjs), never a resolved copy. The
# hook names other files of its capability, so the bundle carries all of it
# beside the npm files. The npm package does not.
node -e '
const fs = require("fs"), path = require("path");
const [packJson, src] = process.argv.slice(1);
const pack = JSON.parse(fs.readFileSync(packJson, "utf8"));
const cap = "oats-package/capabilities/aweb-messaging";
const add = fs.readdirSync(path.join(src, cap), { recursive: true }).filter((f) => !fs.statSync(path.join(src, cap, f)).isDirectory()).sort().map((f) => `${cap}/${f}`);
const have = new Set(pack[0].files.map((f) => f.path));
for (const p of add) {
  if (have.has(p)) throw new Error(`${p} is already in the npm files`);
  if (!fs.statSync(path.join(src, p)).isFile()) throw new Error(`${p} is not a file`);
  pack[0].files.push({ path: p });
}
fs.writeFileSync(packJson, JSON.stringify(pack));
' "$OUT/source/pack.json" "$SRC"
COMPONENT="$(node -p 'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).version' "$SRC/oats-package/oats-package.json")"
node -e '
const [file, component, revision] = process.argv.slice(1), fs = require("fs");
const catalog = JSON.parse(fs.readFileSync(file, "utf8")), entry = catalog.packages?.["oats.framework"];
if (!entry) throw new Error(`${file} has no oats.framework entry`);
if (!/^\d+(\.\d+)*$/.test(component)) throw new Error(`the component version ${component} already has a suffix`);
entry.pair = { version: `${component}+${revision.slice(0, 12)}`, commit: revision };
fs.writeFileSync(file, JSON.stringify(catalog, null, 2) + "\n");
' "$SRC/package-catalog.json" "$COMPONENT" "$REVISION"

STAGE="$OUT/stage"
mkdir "$STAGE"
node scripts/framework-bundle.mjs stage --source "$SRC" --node-modules "$SRC/node_modules" \
  --launcher "$SRC/aweb-framework" --launcher-name aweb-framework --pack-json "$OUT/source/pack.json" \
  --target "$TARGET" --out "$STAGE/framework" > "$OUT/stage-receipt.json"
case "$GOOS" in
  darwin|linux)
    GOOS="$GOOS" GOARCH="$GOARCH" python3 scripts/e2e/installed/aegi17-custody/build.py \
      --managed-helper "$STAGE/framework/aweb-resident-custody"
    ;;
esac
DIGEST="$(node scripts/framework-bundle.mjs digest "$STAGE/framework")"
node -e '
const fs = require("fs");
const [file, digest, helper] = process.argv.slice(1);
const receipt = JSON.parse(fs.readFileSync(file, "utf8"));
receipt.bundle_sha256 = digest;
if (fs.existsSync(helper)) {
  receipt.file_count++;
  receipt.byte_count += fs.statSync(helper).size;
}
fs.writeFileSync(file, JSON.stringify(receipt, null, 2) + "\n");
' "$OUT/stage-receipt.json" "$DIGEST" "$STAGE/framework/aweb-resident-custody"

(cd cli/go && GOOS="$GOOS" GOARCH="$GOARCH" CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$VERSION -X main.commit=$REVISION -X main.commitRepo=github.com/awebai/aweb \
  -X main.frameworkSourceRevision=$REVISION -X main.frameworkSourceTree=$TREE \
  -X main.frameworkComponentVersion=$COMPONENT -X main.frameworkBundleSHA256=$DIGEST" \
  -o "$STAGE/aweb" ./aweb/cmd/aweb)

ARCHIVE="aweb-$VERSION-$GOOS-$GOARCH.tar.gz"
(cd cli/go && go run ./aweb/internal/releasepair/cmd/aweb-release-pair archive "$STAGE" "$OUT/$ARCHIVE")
(cd cli/go && go run ./aweb/internal/releasepair/cmd/aweb-release-pair install "$OUT/$ARCHIVE" "$OUT/round-trip" "$DIGEST")
rm -rf "$OUT/round-trip"
(cd cli/go && GOOS="$GOOS" GOARCH="$GOARCH" CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" \
  -o "$OUT/aweb-release-pair" ./aweb/internal/releasepair/cmd/aweb-release-pair)

sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
node -e '
const [out, version, target, revision, tree, component, digest, executable, archive, archiveSha, installerSha] = process.argv.slice(1);
require("fs").writeFileSync(`${out}/build-receipt.json`, JSON.stringify({
  version, target,
  framework: { source_revision: revision, source_tree: tree, component_version: component, bundle_sha256: digest },
  executable_sha256: executable, archive, archive_sha256: archiveSha,
  installer: "aweb-release-pair", installer_sha256: installerSha,
}, null, 2) + "\n", { flag: "wx" });
' "$OUT" "$VERSION" "$TARGET" "$REVISION" "$TREE" "$COMPONENT" "$DIGEST" "$(sha "$STAGE/aweb")" "$ARCHIVE" "$(sha "$OUT/$ARCHIVE")" "$(sha "$OUT/aweb-release-pair")"
cat "$OUT/build-receipt.json"

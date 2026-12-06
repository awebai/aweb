#!/usr/bin/env bash
# Build a disposable development release pair for this host's target: the
# native aweb executable bound to its private framework bundle
# (docs/design/aweb-cli.md section 2.8.1). Not a release: nothing is tagged,
# published or uploaded.
#
#   scripts/build-aweb-dev-pair.sh --version VERSION --out DIR
#
# From the committed HEAD, with framework/ and cli/go clean:
#   1. framework/'s exact committed tree is exported outside the checkout and
#      its locked runtime closure installed (npm ci --omit=dev, no scripts);
#   2. scripts/framework-bundle.mjs stages the bundle once, with
#      framework/aweb-framework as its launcher, and gives its digest;
#   3. aweb is built with the four framework fields stamped with -X;
#   4. the pair is archived, and the archive is installed once into DIR on
#      the same filesystem, which must digest to the stamped value.
# DIR must not exist, and its parent chain must pass the bundle ownership
# rule (owned by you or root, no group or other write), because step 4 runs
# the verifier's own walk. DIR/build-receipt.json binds the sources, the
# digest and the bytes of the executable and the archive.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

usage() { echo "usage: $0 --version VERSION --out DIR" >&2; exit 2; }
VERSION="" OUT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="${2:-}"; shift 2 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    *) usage ;;
  esac
done
[[ -n "$VERSION" && -n "$OUT" ]] || usage
[[ "$OUT" = /* ]] || { echo "--out must be an absolute path" >&2; exit 2; }
[[ ! -e "$OUT" ]] || { echo "$OUT already exists" >&2; exit 1; }

cd "$ROOT"
REVISION="$(git rev-parse --verify HEAD)"
if [[ -n "$(git status --porcelain -- framework cli/go scripts/framework-bundle.mjs)" ]]; then
  echo "framework/, cli/go or the packager has uncommitted changes; build from a committed tree" >&2
  exit 1
fi
TREE="$(git rev-parse --verify "HEAD:framework")"
GOOS="$(cd cli/go && go env GOOS)"
GOARCH="$(cd cli/go && go env GOARCH)"
TARGET="$GOOS/$GOARCH"

mkdir "$OUT"
SRC="$OUT/source/framework"
mkdir -p "$SRC"
git archive "$TREE" | tar -x -C "$SRC"
(cd "$SRC" && npm ci --omit=dev --ignore-scripts --no-audit --no-fund >/dev/null)
(cd "$SRC" && npm pack --dry-run --json --ignore-scripts 2>/dev/null) > "$OUT/source/pack.json"
COMPONENT="$(node -p 'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).version' "$SRC/oats-package/oats-package.json")"

STAGE="$OUT/stage"
mkdir "$STAGE"
node scripts/framework-bundle.mjs stage --source "$SRC" --node-modules "$SRC/node_modules" \
  --launcher "$SRC/aweb-framework" --launcher-name aweb-framework --pack-json "$OUT/source/pack.json" \
  --target "$TARGET" --out "$STAGE/framework" > "$OUT/stage-receipt.json"
DIGEST="$(node -p 'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).bundle_sha256' "$OUT/stage-receipt.json")"

(cd cli/go && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$VERSION -X main.commit=$REVISION -X main.commitRepo=github.com/awebai/aweb \
  -X main.frameworkSourceRevision=$REVISION -X main.frameworkSourceTree=$TREE \
  -X main.frameworkComponentVersion=$COMPONENT -X main.frameworkBundleSHA256=$DIGEST" \
  -o "$STAGE/aweb" ./aweb/cmd/aweb)

ARCHIVE="aweb-$VERSION-$GOOS-$GOARCH.tar.gz"
(cd cli/go && go run ./aweb/internal/releasepair/cmd/aweb-release-pair archive "$STAGE" "$OUT/$ARCHIVE")
(cd cli/go && go run ./aweb/internal/releasepair/cmd/aweb-release-pair install "$OUT/$ARCHIVE" "$OUT/round-trip" "$DIGEST")
rm -rf "$OUT/round-trip"

sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
node -e '
const [out, version, target, revision, tree, component, digest, executable, archive, archiveSha] = process.argv.slice(1);
require("fs").writeFileSync(`${out}/build-receipt.json`, JSON.stringify({
  version, target,
  framework: { source_revision: revision, source_tree: tree, component_version: component, bundle_sha256: digest },
  executable_sha256: executable, archive, archive_sha256: archiveSha,
}, null, 2) + "\n", { flag: "wx" });
' "$OUT" "$VERSION" "$TARGET" "$REVISION" "$TREE" "$COMPONENT" "$DIGEST" "$(sha "$STAGE/aweb")" "$ARCHIVE" "$(sha "$OUT/$ARCHIVE")"
cat "$OUT/build-receipt.json"

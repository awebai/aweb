#!/usr/bin/env bash
# Build the aweb client release: one release pair for each supported
# platform (docs/native-aweb-install.md), gathered into one directory with
# checksums.txt over every file. Nothing is tagged, published or uploaded:
# .github/workflows/aweb-release.yml publishes what this builds.
#
#   scripts/build-aweb-release.sh --version VERSION --out DIR
#   scripts/build-aweb-release.sh --verify DIR --version VERSION --commit SHA
#
# Each pair is scripts/build-aweb-dev-pair.sh's, from the committed HEAD:
#   aweb-VERSION-OS-ARCH.tar.gz   the archive aweb-release-pair installs
#   aweb-release-pair-OS-ARCH     that platform's installer
#   build-receipt-OS-ARCH.json    the pair's receipt, naming both
# and once for the release:
#   install-aweb.sh               scripts/install-aweb.sh at HEAD, so that
#                                 releases/latest/download/install-aweb.sh is
#                                 always the newest release's installer
# checksums.txt is sha256sum's format, as goreleaser writes it for aw: one
# "SHA256  NAME" line for each of those files, sorted by name.
# release-manifest.json lists those files and checksums.txt, and
# release-statement.txt is the statement the release key signs
# (scripts/aweb-release-manifest.mjs create); the signature is added later,
# as docs/release.md says.
#
# --verify refuses unless DIR is exactly VERSION's release built from commit
# SHA: checksums.txt lists exactly the three files of each platform and
# install-aweb.sh, each once, DIR holds exactly those files and checksums.txt,
# each matches its digest, each receipt names VERSION, its platform and SHA,
# install-aweb.sh is scripts/install-aweb.sh at SHA, and the manifest and
# statement are those files' and VERSION's, at SHA.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PLATFORMS=(darwin/arm64 linux/amd64 linux/arm64)

usage() { echo "usage: $0 --version VERSION --out DIR | --verify DIR --version VERSION --commit SHA" >&2; exit 2; }

verify() {
  AWEB_RELEASE_VERIFIER="$ROOT/scripts/aweb-release-verify.cjs" AWEB_RELEASE_ROOT="$ROOT" node - "$1" "$2" "$3" "${PLATFORMS[@]}" <<'EOF'
const fs = require('fs'), path = require('path'), crypto = require('crypto'), { spawnSync } = require('child_process');
const [dir, version, commit, ...platforms] = process.argv.slice(2);
const refuse = (why) => { console.error(`${dir}: ${why}`); process.exit(1); };
const expected = platforms.flatMap((target) => {
  const name = target.replace('/', '-');
  return [`aweb-${version}-${name}.tar.gz`, `aweb-release-pair-${name}`, `build-receipt-${name}.json`];
}).concat('install-aweb.sh');
const list = path.join(dir, 'checksums.txt');
if (!fs.existsSync(list)) refuse('checksums.txt is missing');
const lines = fs.readFileSync(list, 'utf8').split('\n');
if (lines.pop() !== '') refuse('checksums.txt does not end with a newline');
const listed = new Map();
lines.forEach((line, i) => {
  const m = /^([0-9a-f]{64})  ([^/\s]+)$/.exec(line);
  if (!m) refuse(`line ${i + 1} of checksums.txt is not "SHA256  NAME"`);
  if (listed.has(m[2])) refuse(`${m[2]} is listed twice in checksums.txt`);
  listed.set(m[2], m[1]);
});
for (const name of expected) if (!listed.has(name)) refuse(`checksums.txt does not list ${name}`);
for (const name of listed.keys()) if (!expected.includes(name)) refuse(`checksums.txt lists ${name}, which is not in aweb ${version}`);
const own = ['checksums.txt', 'release-manifest.json', 'release-statement.txt'];
for (const name of fs.readdirSync(dir).sort()) {
  if (!own.includes(name) && !listed.has(name)) refuse(`${name} is not in checksums.txt`);
}
for (const [name, want] of listed) {
  const file = path.join(dir, name);
  if (!fs.existsSync(file)) refuse(`${name} is missing`);
  const got = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  if (got !== want) refuse(`${name} does not match checksums.txt`);
}
for (const target of platforms) {
  const name = target.replace('/', '-'), file = `build-receipt-${name}.json`;
  const receipt = JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8'));
  if (receipt.version !== version) refuse(`${file} is for aweb ${receipt.version}, not ${version}`);
  if (receipt.target !== target) refuse(`${file} is for ${receipt.target}, not ${target}`);
  if (receipt.archive !== `aweb-${version}-${name}.tar.gz` || receipt.installer !== `aweb-release-pair-${name}`) refuse(`${file} names ${receipt.archive} and ${receipt.installer}`);
  if (receipt.framework?.source_revision !== commit) refuse(`${file} was built from ${receipt.framework?.source_revision}, not ${commit}`);
}
// The installer is the reviewed one: the commit's own scripts/install-aweb.sh.
const installer = spawnSync('git', ['-C', process.env.AWEB_RELEASE_ROOT, 'show', `${commit}:scripts/install-aweb.sh`], { maxBuffer: 1 << 24 });
if (installer.status !== 0) refuse(`cannot read scripts/install-aweb.sh at ${commit}`);
if (!fs.readFileSync(path.join(dir, 'install-aweb.sh')).equals(installer.stdout)) refuse(`install-aweb.sh is not scripts/install-aweb.sh at ${commit}`);
// The manifest and statement, before they are signed: the manifest lists
// exactly these files and checksums.txt, and the statement names it.
for (const name of own.slice(1)) if (!fs.existsSync(path.join(dir, name))) refuse(`${name} is missing`);
const { canonical } = require(process.env.AWEB_RELEASE_VERIFIER);
const manifestBytes = fs.readFileSync(path.join(dir, 'release-manifest.json'));
const manifest = JSON.parse(manifestBytes);
const entry = (name) => { const b = fs.readFileSync(path.join(dir, name)); return { sha256: crypto.createHash('sha256').update(b).digest('hex'), size: b.length }; };
const artifacts = Object.fromEntries([...listed.keys(), 'checksums.txt'].sort().map((name) => [name, entry(name)]));
if (canonical(manifest) !== manifestBytes.toString('utf8')
    || canonical(manifest) !== canonical({ artifacts, schema: 'aweb-release-manifest-v1', source_commit: commit, version })) {
  refuse('release-manifest.json is not the manifest of these files, this version and this commit');
}
const statement = `aweb-release-statement-v1\nversion=${version}\nsource_commit=${commit}\nmanifest_sha256=${crypto.createHash('sha256').update(manifestBytes).digest('hex')}\n`;
if (fs.readFileSync(path.join(dir, 'release-statement.txt'), 'utf8') !== statement) refuse('release-statement.txt is not the statement of release-manifest.json');
console.log(`${dir}: aweb ${version} from ${commit}, ${listed.size} files matching checksums.txt and the manifest`);
EOF
}

# The release spellings aw uses (scripts/release_versions.py NPM_VERSION).
release_version() {
  [[ "$1" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$ ]] \
    || { echo "--version must be X.Y.Z or X.Y.Z-rc.N" >&2; exit 2; }
}

VERSION="" OUT="" CHECK="" COMMIT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="${2-}"; shift 2 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    --verify) CHECK="${2:-}"; shift 2 ;;
    --commit) COMMIT="${2:-}"; shift 2 ;;
    *) usage ;;
  esac
done
if [[ -n "$CHECK" ]]; then
  [[ -z "$OUT" && -n "$VERSION" && -n "$COMMIT" ]] || usage
  release_version "$VERSION"
  [[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || { echo "--commit must be a full commit SHA" >&2; exit 2; }
  verify "$CHECK" "$VERSION" "$COMMIT"
  exit
fi
[[ -z "$COMMIT" ]] || usage
release_version "$VERSION"
[[ -n "$OUT" ]] || usage
[[ "$OUT" = /* ]] || { echo "--out must be an absolute path" >&2; exit 2; }
[[ ! -e "$OUT" ]] || { echo "$OUT already exists" >&2; exit 1; }

# The pairs are built beside OUT, so their install checks the same parent chain.
WORK="$OUT.pairs"
[[ ! -e "$WORK" ]] || { echo "$WORK already exists" >&2; exit 1; }
mkdir "$WORK"
trap 'rm -rf "$WORK"' EXIT
STAGE="$WORK/release"
mkdir "$STAGE"
for target in "${PLATFORMS[@]}"; do
  platform="${target/\//-}"
  bash "$ROOT/scripts/build-aweb-dev-pair.sh" --version "$VERSION" --target "$target" --out "$WORK/$platform" >/dev/null
  pair="$WORK/$platform"
  archive="aweb-$VERSION-$platform.tar.gz"
  cp "$pair/$archive" "$STAGE/$archive"
  cp "$pair/aweb-release-pair" "$STAGE/aweb-release-pair-$platform"
  node -e '
const fs = require("fs");
const [from, to, archive, installer] = process.argv.slice(1);
const receipt = JSON.parse(fs.readFileSync(from, "utf8"));
if (receipt.archive !== archive) throw new Error(`${from} names ${receipt.archive}, not ${archive}`);
receipt.installer = installer;
fs.writeFileSync(to, JSON.stringify(receipt, null, 2) + "\n", { flag: "wx" });
' "$pair/build-receipt.json" "$STAGE/build-receipt-$platform.json" "$archive" "aweb-release-pair-$platform"
done
git -C "$ROOT" show HEAD:scripts/install-aweb.sh > "$STAGE/install-aweb.sh"
(cd "$STAGE" && for name in $(ls | LC_ALL=C sort); do
  printf '%s  %s\n' "$(shasum -a 256 "$name" | cut -d' ' -f1)" "$name"
done) > "$WORK/checksums.txt"
mv "$WORK/checksums.txt" "$STAGE/checksums.txt"
node "$ROOT/scripts/aweb-release-manifest.mjs" create --dir "$STAGE" --version "$VERSION" --commit "$(git -C "$ROOT" rev-parse --verify HEAD)"
verify "$STAGE" "$VERSION" "$(git -C "$ROOT" rev-parse --verify HEAD)" >/dev/null
mv "$STAGE" "$OUT"
cat "$OUT/checksums.txt"

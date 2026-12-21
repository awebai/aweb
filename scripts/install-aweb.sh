#!/bin/sh
# Installs aweb for this user, in one of two ways.
#
# Downloaded and run, as docs/native-aweb-install.md says:
#   curl -fsSL https://raw.githubusercontent.com/awebai/aweb/aweb-vVERSION/scripts/install-aweb.sh | AWEB_VERSION=VERSION sh
# It downloads this platform's release from the aweb-vVERSION GitHub Release
# (scripts/build-aweb-release.sh builds it) and verifies every file against
# the release's checksums.txt. It refuses, and installs nothing, when
# checksums.txt cannot be downloaded, has no single well-formed entry for a
# file, or does not match it. There is no skip.
# Until the signed release manifest (aweb-aegn.12.4), checksums.txt comes from
# the same release as the files: it shows they downloaded whole and are the
# release's, and authenticity rests on HTTPS to the release host.
#   AWEB_VERSION            the release to install; without it, the highest
#                           aweb-vX.Y.Z release that is not a release candidate
#   AWEB_RELEASE_BASE_URL   an HTTPS mirror holding aweb-vVERSION/ releases,
#                           which needs AWEB_VERSION or AWEB_RELEASES_API_URL
#   AWEB_RELEASES_API_URL   an HTTPS list of releases in GitHub's API form,
#                           in place of github.com's (tests use it)
#
# From a release pair in a directory, only when asked, as a gate stages one:
#   AWEB_INSTALL_FROM=DIR   install the archive, aweb-release-pair and
#                           build-receipt.json in DIR, checking only what the
#                           receipt says. Nothing is downloaded or verified.
set -eu
umask 077

stop() { echo "install-aweb.sh: $1" >&2; exit 1; }
command -v node >/dev/null || stop "install Node.js first"
# aweb refuses a Node.js that a group or others can write (checkNodeOwnership,
# cli/go/aweb/internal/frameworkbundle), as nvm makes it under umask 002.
node -e '
const fs = require("fs"), path = require("path"), node = fs.realpathSync(process.argv[1]), open = [];
for (let at = node; ; at = path.dirname(at)) {
  const { mode, gid } = fs.statSync(at);
  const admin = process.platform === "darwin" && gid === 80 && at !== node;
  if (mode & (admin ? 0o002 : 0o022)) open.push(at);
  if (at === path.dirname(at)) break;
}
if (open.length) {
  const quote = at => "\x27" + at.replaceAll("\x27", "\x27\\\x27\x27") + "\x27";
  console.error("install-aweb.sh: other users may be able to change your Node.js, so aweb would not run it.");
  console.error("Run this, then install again:\n  chmod go-w " + open.map(quote).join(" "));
  process.exit(1);
}
' "$(command -v node)"

REPOSITORY=awebai/aweb
PLATFORMS="darwin/arm64 and linux/amd64"

# This machine's release platform, as GOOS/GOARCH (cli/go/install.sh's
# detect_platform). A Mac's shell under Rosetta reports x86_64.
platform() {
  case "$(uname -s)" in
    Darwin) os=darwin ;;
    Linux) os=linux ;;
    *) os=$(uname -s | tr '[:upper:]' '[:lower:]') ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) arch=$(uname -m) ;;
  esac
  if [ "$os/$arch" = darwin/amd64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
    arch=arm64
  fi
  case "$os/$arch" in
    darwin/arm64|linux/amd64) echo "$os/$arch" ;;
    *) stop "aweb has no release for $os/$arch: it runs on $PLATFORMS" ;;
  esac
}

# fetch URL FILE: HTTPS only, redirects included, failing on any HTTP error.
# curl only: wget's --https-only does not hold on a single fetch's redirects.
fetch() {
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$2" "$1"
}

# The highest aweb-vX.Y.Z release that is neither a draft nor a release
# candidate. Releases are listed newest first and include other products'
# releases, so every page is read, up to ten.
newest() {
  api="${AWEB_RELEASES_API_URL:-https://api.github.com/repos/$REPOSITORY/releases}"
  page=1
  while :; do
    fetch "$api?per_page=100&page=$page" "$1/releases-$page.json" \
      || stop "could not list the aweb releases at $api; set AWEB_VERSION to the release to install"
    count=$(node -p 'const r = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); Array.isArray(r) ? r.length : -1' "$1/releases-$page.json")
    [ "$count" -ge 0 ] || stop "$api did not list releases; set AWEB_VERSION to the release to install"
    [ "$count" -eq 100 ] && [ "$page" -lt 10 ] || break
    page=$((page + 1))
  done
  node -e '
const fs = require("fs"), path = require("path");
const [dir, pages] = [process.argv[1], Number(process.argv[2])];
const versions = [];
for (let page = 1; page <= pages; page++) {
  for (const r of JSON.parse(fs.readFileSync(path.join(dir, `releases-${page}.json`), "utf8"))) {
    const m = !r.draft && !r.prerelease && /^aweb-v(\d+)\.(\d+)\.(\d+)$/.exec(r.tag_name || "");
    if (m) versions.push(m.slice(1).map(Number));
  }
}
if (!versions.length) process.exit(1);
versions.sort((a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2]);
console.log(versions.pop().join("."));
' "$1" "$page" || stop "found no aweb release in the newest $((page * 100)) releases at $api; set AWEB_VERSION to the release to install"
}

# verify DIR NAME...: each NAME has exactly one well-formed entry in
# DIR/checksums.txt, and its file in DIR matches it.
verify() {
  node -e '
const fs = require("fs"), path = require("path"), crypto = require("crypto");
const [dir, ...names] = process.argv.slice(1);
const refuse = (why) => { console.error(`install-aweb.sh: ${why}; nothing was installed`); process.exit(1); };
const entries = fs.readFileSync(path.join(dir, "checksums.txt"), "utf8").split("\n");
for (const name of names) {
  const found = entries.filter((line) => line.endsWith(`  ${name}`));
  if (found.length === 0) refuse(`checksums.txt has no entry for ${name}`);
  if (found.length > 1) refuse(`checksums.txt has more than one entry for ${name}`);
  const want = /^([0-9a-f]{64})  /.exec(found[0]);
  if (!want || found[0] !== `${want[1]}  ${name}`) refuse(`the checksums.txt entry for ${name} is not "SHA256  NAME"`);
  const got = crypto.createHash("sha256").update(fs.readFileSync(path.join(dir, name))).digest("hex");
  if (got !== want[1]) refuse(`${name} does not match checksums.txt: it was changed, or did not download whole`);
}
' "$@"
}

# download: this platform's release into a private directory, verified.
# Sets dir and receipt for install_pair.
download() {
  version="${AWEB_VERSION:-}"
  base="${AWEB_RELEASE_BASE_URL:-}"
  if [ -n "${AWEB_RELEASES_API_URL:-}" ]; then
    case "$AWEB_RELEASES_API_URL" in
      https://*) ;;
      *) stop "AWEB_RELEASES_API_URL must be an https:// URL" ;;
    esac
  fi
  if [ -n "$base" ]; then
    case "$base" in
      https://*) ;;
      *) stop "AWEB_RELEASE_BASE_URL must be an https:// URL" ;;
    esac
    [ -n "$version" ] || [ -n "${AWEB_RELEASES_API_URL:-}" ] \
      || stop "AWEB_RELEASE_BASE_URL needs AWEB_VERSION, the release to install"
  fi
  command -v curl >/dev/null 2>&1 || stop "install curl first"
  if [ -n "$version" ]; then
    printf '%s\n' "$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$' \
      || stop "AWEB_VERSION must be X.Y.Z or X.Y.Z-rc.N, such as 1.2.3"
  fi
  target=$(platform)
  dir=$(mktemp -d "${TMPDIR:-/tmp}/aweb-install.XXXXXX")
  trap 'rm -rf "$dir"' EXIT
  [ -n "$version" ] || version=$(newest "$dir")
  url="${base:-https://github.com/$REPOSITORY/releases/download}/aweb-v$version"
  name=$(printf '%s' "$target" | tr / -)
  archive="aweb-$version-$name.tar.gz" installer="aweb-release-pair-$name" receipt="build-receipt-$name.json"

  echo "Downloading aweb $version for $target..."
  fetch "$url/checksums.txt" "$dir/checksums.txt" \
    || stop "could not download checksums.txt from $url, so the release cannot be verified; nothing was installed"
  # The signed release manifest authenticates checksums.txt here, before
  # anything else is downloaded (aweb-aegn.12.4).
  for file in "$receipt" "$installer" "$archive"; do
    fetch "$url/$file" "$dir/$file" || stop "could not download $file from $url; nothing was installed"
  done
  verify "$dir" "$receipt" "$installer" "$archive"

  node -e '
const [file, version, target, archive, installer] = process.argv.slice(1);
const receipt = JSON.parse(require("fs").readFileSync(file, "utf8")), name = require("path").basename(file);
const refuse = (why) => { console.error(`install-aweb.sh: ${name} ${why}; nothing was installed`); process.exit(1); };
if (receipt.version !== version) refuse(`is for aweb ${receipt.version}, not ${version}`);
if (receipt.target !== target) refuse(`is for ${receipt.target}, not ${target}`);
if (receipt.archive !== archive || receipt.installer !== installer) refuse(`names ${receipt.archive} and ${receipt.installer}`);
' "$dir/$receipt" "$version" "$target" "$archive" "$installer"
}

if [ -n "${AWEB_INSTALL_FROM:-}" ]; then
  [ -f "$AWEB_INSTALL_FROM/build-receipt.json" ] || stop "$AWEB_INSTALL_FROM has no build-receipt.json"
  dir=$(cd "$AWEB_INSTALL_FROM" && pwd) receipt=build-receipt.json
else
  download
fi

field() { node -p "JSON.parse(require('fs').readFileSync(process.argv[1])).$1" "$dir/$receipt"; }
version=$(field version) archive=$(field archive) installer=$(field installer) digest=$(field framework.bundle_sha256)

releases="$HOME/.local/share/aweb" bin="$HOME/.local/bin"
release="$releases/$version" staging="$releases/.installing"
if [ -e "$bin/aweb" ] || [ -L "$bin/aweb" ]; then
  case "$(readlink "$bin/aweb")" in
    "$releases"/*) ;;
    *) stop "$bin/aweb is not this installer's, so it is left as it is; move it away first" ;;
  esac
fi
mkdir -p "$releases" "$bin"
if [ -e "$release" ]; then
  node -e '
const [file, want] = process.argv.slice(1), fs = require("fs");
const got = fs.existsSync(file) && require("crypto").createHash("sha256").update(fs.readFileSync(file)).digest("hex");
process.exit(got === want ? 0 : 1);
' "$release/aweb" "$(field executable_sha256)" || stop "$release holds another build of this version; move it away first"
else
  # Moved into place whole, so an install that is killed leaves no release.
  rm -rf "$staging"
  chmod u+x "$dir/$installer"
  (cd "$dir" && "./$installer" install "$archive" "$staging" "$digest")
  mv "$staging" "$release"
fi
ln -sfn "$release/aweb" "$bin/aweb"

echo "aweb $version is installed."
case ":$PATH:" in
  *":$bin:"*) ;;
  *) echo "Run this now, and add it to your shell's startup file:"
     echo "  export PATH=\"$bin:\$PATH\"" ;;
esac

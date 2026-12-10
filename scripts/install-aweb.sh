#!/bin/sh
# Installs aweb for this user from the release pair beside this file: the
# archive, aweb-release-pair and build-receipt.json. A person is given the
# four files, this one as install.sh (docs/native-aweb-install.md).
set -eu
umask 077
cd "$(dirname "$0")"

stop() { echo "install.sh: $1" >&2; exit 1; }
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
  console.error("install.sh: other users may be able to change your Node.js, so aweb would not run it.");
  console.error("Run this, then sh install.sh again:\n  chmod go-w " + open.map(quote).join(" "));
  process.exit(1);
}
' "$(command -v node)"
field() { node -p "JSON.parse(require('fs').readFileSync('build-receipt.json')).$1"; }
version=$(field version) archive=$(field archive) digest=$(field framework.bundle_sha256)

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
  chmod u+x aweb-release-pair
  ./aweb-release-pair install "$archive" "$staging" "$digest"
  mv "$staging" "$release"
fi
ln -sfn "$release/aweb" "$bin/aweb"

echo "aweb $version is installed."
case ":$PATH:" in
  *":$bin:"*) ;;
  *) echo "Run this now, and add it to your shell's startup file:"
     echo "  export PATH=\"$bin:\$PATH\"" ;;
esac

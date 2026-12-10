#!/bin/sh
# Installs aweb for this user from the release pair beside this file: the
# archive, aweb-release-pair and build-receipt.json. A person is given the
# four files, this one as install.sh (docs/native-aweb-install.md).
set -eu
umask 077
cd "$(dirname "$0")"

command -v node >/dev/null || { echo "install.sh: install Node.js first" >&2; exit 1; }
field() { node -p "JSON.parse(require('fs').readFileSync('build-receipt.json')).$1"; }
version=$(field version) archive=$(field archive) digest=$(field framework.bundle_sha256)

releases="$HOME/.local/share/aweb" bin="$HOME/.local/bin"
if [ -e "$bin/aweb" ] && [ ! -L "$bin/aweb" ]; then
  echo "install.sh: $bin/aweb is not a link, so it is left as it is; move it away first" >&2
  exit 1
fi
mkdir -p "$releases" "$bin"
if [ ! -e "$releases/$version" ]; then
  chmod u+x aweb-release-pair
  ./aweb-release-pair install "$archive" "$releases/$version" "$digest"
fi
ln -sfn "$releases/$version/aweb" "$bin/aweb"

echo "aweb $version is installed."
case ":$PATH:" in
  *":$bin:"*) ;;
  *) echo "Run this now, and add it to your shell's startup file:"
     echo "  export PATH=\"$bin:\$PATH\"" ;;
esac

#!/bin/sh
# make-registry-key.sh DIR: make DIR/standing.pem, the key a registry signs its
# feed with, unless it is there. Run as root, it is the registry image's user's.
set -eu
key="$1/standing.pem"
if [ -s "$key" ]; then
  exit 0
fi
umask 077
{
  echo '-----BEGIN ED25519 PRIVATE KEY-----'
  head -c 32 /dev/urandom | base64
  echo '-----END ED25519 PRIVATE KEY-----'
} > "$key.new"
if [ "$(id -u)" = 0 ]; then
  chown 1001:1001 "$key.new"
fi
mv "$key.new" "$key"

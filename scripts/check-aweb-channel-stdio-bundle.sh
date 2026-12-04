#!/usr/bin/env bash
# aweb embeds two builds of channel-core (go:embed): the channel loop on stdio,
# cli/go/aweb/internal/channelstdio/channel_stdio_bundle.mjs, and the wake
# runner, cli/go/aweb/internal/wake/channel_core_runner_bundle.mjs. Copied from
# the wake bundle check (scripts/check-wake-channel-core-bundle.sh on main).
# Fail when the selected bundle differs from a fresh build of its current entry
# and channel-core source.
#   --artifact NAME  channel-stdio (the default) or wake-runner
#   (no args)        check the committed bundle
#   --write          rebuild the committed bundle
#   --self-test      a clean build passes; a channel-core source change made
#                    after the bundle was built is refused
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# esbuild path comments are relative to the working directory.
cd "$ROOT"
ESBUILD="$ROOT/packages/channel/node_modules/.bin/esbuild"
if [[ ! -x "$ESBUILD" ]]; then
  echo "missing pinned esbuild at packages/channel/node_modules/.bin/esbuild" >&2
  exit 1
fi
version="$($ESBUILD --version)"
if [[ "$version" != "0.27.5" ]]; then
  echo "unexpected esbuild version $version (want 0.27.5)" >&2
  exit 1
fi
TSC="$ROOT/packages/channel-core/node_modules/.bin/tsc"
if [[ ! -x "$TSC" ]]; then
  echo "missing pinned tsc at packages/channel-core/node_modules/.bin/tsc" >&2
  exit 1
fi
ARTIFACT=channel-stdio
if [[ "${1:-}" == "--artifact" ]]; then
  ARTIFACT="${2:-}"
  shift 2 || true
fi
# Each artifact: its directory, its entry and the sources the entry imports
# from that directory, its bundle, and a channel-core source change that the
# bundle includes, for the self-test.
case "$ARTIFACT" in
  channel-stdio)
    LABEL="channel stdio"
    DIR=cli/go/aweb/internal/channelstdio
    ENTRY=channel_stdio_entry.ts
    SOURCES=(channel_stdio_entry.ts)
    BUNDLE=channel_stdio_bundle.mjs
    STALE_MESSAGE="aweb channel stdio bundle is stale; rebuild with scripts/check-aweb-channel-stdio-bundle.sh --write after editing entry/core"
    # startChannelLoop's delivery store, which the stdio loop bundles.
    PROBE_FROM='"\.aw", "channel-delivered-ids\.json"'
    PROBE_TO='".aw", "channel-delivered-ids.json channel-stdio-bundle-freshness-probe"'
    PROBE=channel-stdio-bundle-freshness-probe
    ;;
  wake-runner)
    LABEL="wake runner"
    DIR=cli/go/aweb/internal/wake
    ENTRY=channel_core_runner_entry.ts
    SOURCES=(channel_core_runner_entry.ts oats_command.ts)
    BUNDLE=channel_core_runner_bundle.mjs
    STALE_MESSAGE="aweb wake runner bundle is stale; rebuild with scripts/check-aweb-channel-stdio-bundle.sh --artifact wake-runner --write after editing entry/core"
    # The default delivery store path, which the wake runner bundles.
    PROBE_FROM='"\.config", "aw", "channel-delivered-ids\.json"'
    PROBE_TO='".config", "aw", "channel-delivered-ids.json wake-runner-bundle-freshness-probe"'
    PROBE=wake-runner-bundle-freshness-probe
    ;;
  *)
    echo "unknown artifact ${ARTIFACT:-(none)} (want channel-stdio or wake-runner)" >&2
    exit 2
    ;;
esac

build_bundle() {
  local out="$1"
  "$ESBUILD" "$DIR/$ENTRY" \
    --bundle --platform=node --format=esm --log-level=warning \
    --banner:js="import { createRequire as __awebCreateRequire } from 'node:module'; const require = __awebCreateRequire(import.meta.url);" \
    --outfile="$out" >/dev/null
}

check_bundle() {
  local committed="$1" fresh
  fresh="$(mktemp)"
  build_bundle "$fresh"
  if ! diff -u "$committed" "$fresh"; then
    rm -f "$fresh"
    echo "$STALE_MESSAGE" >&2
    return 1
  fi
  rm -f "$fresh"
}

self_test() {
  local tmp out status
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/aweb-$ARTIFACT-bundle.XXXXXX")"
  trap 'rm -rf "$tmp"' RETURN
  mkdir -p "$tmp/$DIR" "$tmp/packages/channel-core" "$tmp/packages/channel/node_modules"
  for source in "${SOURCES[@]}"; do
    cp "$ROOT/$DIR/$source" "$tmp/$DIR/"
  done
  cp -R "$ROOT/packages/channel-core/src" "$tmp/packages/channel-core/src"
  ln -s "$ROOT/packages/channel-core/node_modules" "$tmp/packages/channel-core/node_modules"
  ln -s "$ROOT/packages/channel/node_modules/.bin" "$tmp/packages/channel/node_modules/.bin"
  (cd "$tmp" && ESBUILD="$ESBUILD" DIR="$DIR" ENTRY="$ENTRY" bash -c "$(declare -f build_bundle); build_bundle $DIR/$BUNDLE")
  if ! out="$(cd "$tmp" && ESBUILD="$ESBUILD" DIR="$DIR" ENTRY="$ENTRY" STALE_MESSAGE="$STALE_MESSAGE" bash -c "$(declare -f build_bundle check_bundle); check_bundle $DIR/$BUNDLE" 2>&1)"; then
    printf 'SELF-TEST FAIL: a freshly built bundle was refused:\n%s\n' "$out" >&2
    return 1
  fi
  # The source moves on after the bundle was built, in code the bundle
  # includes.
  sed -i.bak "s/$PROBE_FROM/$PROBE_TO/" "$tmp/packages/channel-core/src/channel.ts"
  rm -f "$tmp/packages/channel-core/src/channel.ts.bak"
  if ! grep -Fq "$PROBE" "$tmp/packages/channel-core/src/channel.ts"; then
    echo "SELF-TEST INCONCLUSIVE: the probe source change was not applied" >&2
    return 1
  fi
  set +e
  out="$(cd "$tmp" && ESBUILD="$ESBUILD" DIR="$DIR" ENTRY="$ENTRY" STALE_MESSAGE="$STALE_MESSAGE" bash -c "$(declare -f build_bundle check_bundle); check_bundle $DIR/$BUNDLE" 2>&1)"
  status=$?
  set -e
  if [[ "$status" -eq 0 ]]; then
    echo "SELF-TEST FAIL: a bundle older than its channel-core source was accepted" >&2
    return 1
  fi
  if ! grep -Fq "$STALE_MESSAGE" <<<"$out" || ! grep -Fq "$PROBE" <<<"$out"; then
    printf 'SELF-TEST INCONCLUSIVE: the stale bundle failed without naming the source change:\n%s\n' "$out" >&2
    return 1
  fi
  echo "self-test passed: a fresh $LABEL bundle passes and a bundle older than its channel-core source fails"
}

case "${1:-}" in
  --self-test)
    self_test
    ;;
  --write)
    "$TSC" --noEmit --strict --skipLibCheck --moduleResolution bundler --module ESNext --target ESNext --lib ESNext --types node --typeRoots "$ROOT/packages/channel-core/node_modules/@types" "$DIR/$ENTRY"
    build_bundle "$DIR/$BUNDLE"
    ;;
  "")
    "$TSC" --noEmit --strict --skipLibCheck --moduleResolution bundler --module ESNext --target ESNext --lib ESNext --types node --typeRoots "$ROOT/packages/channel-core/node_modules/@types" "$DIR/$ENTRY"
    check_bundle "$DIR/$BUNDLE"
    ;;
  *)
    echo "usage: $0 [--artifact channel-stdio|wake-runner] [--write|--self-test]" >&2
    exit 2
    ;;
esac

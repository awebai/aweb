#!/usr/bin/env bash
# The aw wake broker embeds cli/go/internal/wake/channel_core_runner_bundle.mjs
# (go:embed), a build of channel-core. aw is frozen on this branch, its wake
# bundle included, so the committed bundle must equal origin/main's byte for
# byte, as check-aw-frozen requires of cli/go/cmd/aw.
#   (no args)    check the committed bundle
#   --self-test  main's bundle passes; a bundle that differs from it is refused
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
BUNDLE=cli/go/internal/wake/channel_core_runner_bundle.mjs
STALE_MESSAGE="aw's wake bundle is frozen with aw; $BUNDLE must equal origin/main's"

check_bundle() {
  local candidate="$1" frozen
  frozen="$(mktemp)"
  git show "origin/main:$BUNDLE" > "$frozen"
  if ! cmp -s "$frozen" "$candidate"; then
    rm -f "$frozen"
    echo "$STALE_MESSAGE" >&2
    return 1
  fi
  rm -f "$frozen"
}

self_test() {
  local tmp out status
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/aweb-wake-bundle.XXXXXX")"
  trap 'rm -rf "$tmp"' RETURN
  git show "origin/main:$BUNDLE" > "$tmp/bundle.mjs"
  if ! out="$(check_bundle "$tmp/bundle.mjs" 2>&1)"; then
    printf "SELF-TEST FAIL: main's bundle was refused:\n%s\n" "$out" >&2
    return 1
  fi
  printf '// wake-bundle-freshness-probe\n' >> "$tmp/bundle.mjs"
  set +e
  out="$(check_bundle "$tmp/bundle.mjs" 2>&1)"
  status=$?
  set -e
  if [[ "$status" -eq 0 ]]; then
    echo "SELF-TEST FAIL: a bundle that differs from main's was accepted" >&2
    return 1
  fi
  if ! grep -Fq "$STALE_MESSAGE" <<<"$out"; then
    printf 'SELF-TEST INCONCLUSIVE: the changed bundle failed without the frozen-bundle message:\n%s\n' "$out" >&2
    return 1
  fi
  echo "self-test passed: main's wake bundle passes and a bundle that differs from it fails"
}

case "${1:-}" in
  --self-test)
    self_test
    ;;
  "")
    check_bundle "$BUNDLE"
    ;;
  *)
    echo "usage: $0 [--self-test]" >&2
    exit 2
    ;;
esac

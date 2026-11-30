#!/usr/bin/env bash
# Print the go test -skip pattern for the frozen aw's main-only tests, named in
# scripts/frozen-aw-main-only-tests.txt. Refuse a name that is not exactly one
# top-level test in cli/go/cmd/aw, so the list cannot hide a renamed test.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LIST="$ROOT/scripts/frozen-aw-main-only-tests.txt"
names=()
while IFS= read -r name; do
  [[ -z "$name" || "$name" == \#* ]] && continue
  count="$(grep -h "^func $name(t \*testing.T)" "$ROOT"/cli/go/cmd/aw/*_test.go | wc -l | tr -d ' ')"
  if [[ "$count" != 1 ]]; then
    echo "frozen-aw-skip: $name is defined $count times in cli/go/cmd/aw, want 1" >&2
    exit 1
  fi
  names+=("$name")
done < "$LIST"
(IFS='|'; printf '^(%s)$\n' "${names[*]}")

#!/usr/bin/env bash
# The unit tests of the parts of `awork` that decide something. Each test file gets a test base of
# its own (test-base.sh), and the files run side by side. The tests of one file share its base, so
# each test makes its own Tasks.
#
#   npm ci                                     one time: the packages of the tests (package.json)
#   ./run-unit.sh                              all of them
#   ./run-unit.sh holder [<options of vitest>] one file
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
VITEST="$HERE/node_modules/vitest/vitest.mjs"
[ -r "$VITEST" ] || { echo "This needs the packages of the tests: run \`npm ci\` in $HERE." >&2; exit 1; }

if [ $# -eq 0 ]; then
  OUT=$(mktemp -d /var/tmp/awork-unit-XXXXXX)
  PIDS=()
  # A second signal must not end this before the folder is gone.
  stop() { trap '' INT TERM; kill "${PIDS[@]}" 2> /dev/null || true; wait; rm -rf -- "${OUT:?}"; }
  trap stop EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  CODE=0
  FILES=("$HERE"/tests/*.test.ts)
  for i in "${!FILES[@]}"; do
    "$HERE/run-unit.sh" "$(basename "${FILES[i]}" .test.ts)" > "$OUT/$i" 2>&1 &
    PIDS[i]=$!
  done
  for i in "${!FILES[@]}"; do
    wait "${PIDS[i]}" || CODE=1
    cat "$OUT/$i"
  done
  PIDS=()
  [ "$CODE" = 0 ] && echo "All ${#FILES[@]} test files passed." || echo "Not all test files passed."
  exit "$CODE"
fi

MORE_ROWS=tests/rows.jsonl
source "$HERE/test-base.sh"

CODE=0
AWORK_TEST_URL="$URL" AWORK_TEST_HOME="$T/home" \
  "$NODE" "$VITEST" run --config "$HERE/vitest.config.ts" "$@" || CODE=$?
exit "$CODE"

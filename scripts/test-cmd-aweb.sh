#!/usr/bin/env bash
# The tests of cli/go/aweb/cmd/aweb in parts, each a process of its own: one
# process has one test certificate, which is valid for an hour
# (aweb_naapp_testing.network), and the whole takes about that long.
#
#   test-cmd-aweb.sh PART PARTS [go test flags]   run one part, from 1 to PARTS
#   test-cmd-aweb.sh --check PARTS                each test is in exactly one part
#
# A test's part is its place in Go's list, so a new test falls into one by itself.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
usage() { sed -n 's/^#   //p' "$root/scripts/test-cmd-aweb.sh" >&2; exit 2; }
number() { [[ "$1" =~ ^[1-9][0-9]*$ ]]; }

cd "$root/cli/go"
package=./aweb/cmd/aweb

# The tests that Go finds for a pattern. A benchmark is listed but not run.
list() {
  local out
  out="$(go test "$package" -list "$1")" || { printf '%s\n' "$out" >&2; return 1; }
  printf '%s\n' "$out" | sed -nE '/^(Test|Example|Fuzz)/p'
}

pattern() { # PART PARTS, of the names in $all
  local names
  names="$(printf '%s\n' "$all" | awk -v part="$1" -v parts="$2" 'NR % parts == part % parts' | paste -sd '|' -)"
  [[ -n "$names" ]] || { echo "part $1 of $2 has no test" >&2; return 1; }
  printf '^(%s)$\n' "$names"
}

if [[ "${1:-}" == --check ]]; then
  [[ $# == 2 ]] && number "$2" || usage
  all="$(list .)"
  pattern "$2" "$2" > /dev/null # The last part is the first to be empty.
  found=""
  for ((part = 1; part <= $2; part++)); do
    of="$(pattern "$part" "$2")"
    tests="$(list "$of")"
    echo "part $part of $2: $(printf '%s\n' "$tests" | wc -l | tr -d ' ') tests"
    found+="$tests"$'\n'
  done
  # Left: in no part. Right: in more than one, or in none of the whole list.
  if ! difference="$(diff <(printf '%s\n' "$all" | sort) <(printf '%s' "$found" | sort))"; then
    printf 'the parts are not the whole list:\n%s\n' "$difference" >&2
    exit 1
  fi
  echo "together: $(printf '%s\n' "$all" | wc -l | tr -d ' ') tests, each in one part"
  exit
fi

[[ $# -ge 2 ]] && number "$1" && number "$2" && (($1 <= $2)) || usage
part="$1" parts="$2"
shift 2
all="$(list .)"
of="$(pattern "$part" "$parts")"
exec go test "$package" -run "$of" -count=1 "$@"

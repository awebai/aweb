#!/usr/bin/env bash
# The trial load of copies of open work, one after the other, into one throwaway base
# (test-base.sh) with one Area and three invented persons. Each copy goes in with its own slugs,
# held by the first person, while the server is stopped. After each load the script reads each
# Project and Task back with `awork`, and it compares an export of the base from before with one
# from after: no row that was there may change. After each load a person writes on a Task of the
# first copy. It prints only slugs and counts, never a text of a copy. Then the server
# stops and the folder goes.
#
#   ./load-copy.sh example-copy.json example-copy-2.json
#
# The direct commands run as act-admin-ana; AWORK_ADMIN=act-admin-ben takes the other admin.
#
# A copy names no holder. A real load gives the person and the Area of each copy to the same
# program (`copy.ts rows`), so one copy is the work of one person's team.
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: load-copy.sh <copy.json>..." >&2; exit 2; }
COPIES=()
for copy in "$@"; do
  [ -r "$copy" ] || { echo "load-copy: cannot read $copy" >&2; exit 2; }
  COPIES+=("$(realpath -- "$copy")")
done
HOLDER=per-ana
AREA=area-kite

source "$(dirname "${BASH_SOURCE[0]}")/test-base.sh"
export AWORK_TEST_URL="$URL" AWORK_TEST_HOME="$T/home"

export_base() { clean "$OMNIGRAPH" export --target "$T/data" --graph work --branch main > "$1" 2> "$T/export.err"; }
# Of a failed command only the engine's name for the fault: the rest can hold a text of a copy.
fault() { grep -oE '@[a-z]+ violation on [A-Za-z]+|already exists' "$1" | sort -u | sed 's/^/    /' || echo "    (its words are not shown: they can hold a text)"; }
awork_as() { clean AWORK_AGENT=fox-1 AWORK_URL="$URL" AWORK_KEY="dev-$1" "$NODE" cli/bin/awork "${@:2}"; }
# A Task of the first copy, which is written on after each load: a later load finds a base in use.
TASK=$("$NODE" -e 'const t = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8")).tasks; console.log((t.find((x) => x.status === "in_progress") ?? t.find((x) => x.status === "inbox") ?? t[0]).slug)' "${COPIES[0]}")

loaded=()
for copy in "${COPIES[@]}"; do
  loaded+=("$copy")
  printf '\n── Load %s\n' "${#loaded[@]}"
  stop_server
  export_base "$T/before.jsonl" || { echo "The export failed:"; fault "$T/export.err"; exit 1; }
  "$NODE" copy.ts rows "${loaded[@]}" --area "$AREA" --holder "$HOLDER" > "$T/copy.jsonl"
  load_rows "$T/copy.jsonl" || { echo "The base refused the rows of the copy:"; fault "$T/load.out"; exit 1; }
  echo "Loaded: $(wc -l < "$T/copy.jsonl") rows, held by $HOLDER, in $AREA"
  if load_rows "$T/copy.jsonl"; then echo "NOT AS EXPECTED: a second load of the same copy was taken."; exit 1; fi
  echo "A second load of the same copy is refused"
  export_base "$T/after.jsonl"
  "$NODE" copy.ts same "$T/before.jsonl" "$T/after.jsonl"
  start_server
  "$NODE" copy.ts check "${loaded[@]}" --holder "$HOLDER"
  awork_as ben note "$TASK" "A line after load ${#loaded[@]}"
done

printf '\n── The first start of that Task, after the last load\n'
awork_as ana item "$TASK" --json > "$T/item"
grep -q '"state": "in_progress"' "$T/item" || awork_as ana next "$TASK"
awork_as ana start "$TASK"

printf '\nAll copies are in the base, whole.\n'

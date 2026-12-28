#!/usr/bin/env bash
# The proof of the export and the restore: three invented persons work in a base (test-base.sh), the
# base is exported for two holders, the file goes into a second, empty base, and both bases are
# compared row for row. Then the persons go on in the second one. It also tries what must be refused.
# It prints each command and its result, and ends with 0 only when all are as expected. Everything is
# in a throwaway folder.
#
#   ./run-backup-test.sh
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/needs.sh"
need_age

source "$(dirname "${BASH_SOURCE[0]}")/test-base.sh"
source "$(dirname "${BASH_SOURCE[0]}")/test-checks.sh"

TOOLS="$(dirname "$NODE"):$(dirname "$OMNIGRAPH"):$PATH"
printf 'dev-export\n' > "$T/export.key"
chmod 600 "$T/export.key"
# Three invented keys. The file of the export names the first two as its holders.
mkdir -m 700 "$T/age"
for who in ana ben cora; do age-keygen -pq=false -o "$T/age/$who.key" 2> /dev/null; done
age-keygen -o "$T/age/newer.key" 2> /dev/null
HOLDERS="$T/age/holders"
{ echo '# Who can open an export'; age-keygen -y "$T/age/ana.key"; age-keygen -y "$T/age/ben.key"; } > "$HOLDERS"
chmod 644 "$HOLDERS"
# export_with <setting>=<value> ... <arguments of export.sh>: the settings win over the usual ones.
export_with() {
  local settings=()
  while [[ $1 == AWORK_* || $1 == PATH=* ]]; do settings+=("$1"); shift; done
  clean PATH="$TOOLS" AWORK_URL="$URL" AWORK_EXPORT_KEY_FILE="$T/export.key" AWORK_EXPORT_RECIPIENTS_FILE="$HOLDERS" \
    "${settings[@]}" ./export.sh "$@"
}
export_to() { export_with "$1"; }
NOT_THIS="$T/not-this.jsonl.gz.age"
# restore_with <setting>=<value> ... <file> <folder>
restore_with() {
  local settings=()
  while [[ $1 == AWORK_* || $1 == PATH=* ]]; do settings+=("$1"); shift; done
  clean PATH="$TOOLS" AWORK_ADMIN=act-admin-ana AWORK_RESTORE_IDENTITY_FILE="$T/age/ana.key" "${settings[@]}" ./restore.sh "$@"
}
restore_from() { restore_with "$1" "$2"; }
open_as() { age --decrypt --identity "$T/age/$1.key" "$2" | gunzip -c; }
lock_of() { clean "$OMNIGRAPH" cluster status --target "$1" --json 2> /dev/null | sed -n 's/.*"lock_id": \(.*\),/\1/p'; }

# What the persons see, without the times of the reads themselves.
seen() {
  local slug
  for slug in proj-k1-first-flight task-k1-01 task-k1-02 task-k1-03 task-k1-04 \
    nt-dec-2026-01-15-the-sail-is-blue task-proposal-2026-01-15-it-has-two-lines; do
    awork_as ana "$slug" --json
  done
  awork_as ben --all --json
  awork_as cora needs --json
  awork_as ana new --since "$MARK" --json
}
seen_in() { seen 2>&1 | grep -v '"read_at"\|"generated_at"\|"mark": "20' > "$1"; }

# ── The work ────────────────────────────────────────────────────────────────

title 'Three persons work in the first base'
run ana project add --area kite 'First flight' --outcome 'It flies for a minute'; ok 'added proj-k1-first-flight'
run ana new; ok 'Mark: '
MARK=$(printf '%s\n' "$OUT" | sed -n 's/^Mark: //p')
printf 'Done is: it holds — "strong" wind, 100 %%\n\n- [x] Cut\tthe cloth\n- [ ] Sew it 🪁\n' > "$T/text.md"
run ana add --project proj-k1-first-flight 'Sew the sail' --body-file "$T/text.md"; ok 'added task-k1-01'
run ben add --project proj-k1-first-flight 'Paint the tail' --owner per-cora; ok 'added task-k1-02' 'held by per-cora'
run ben add --project proj-k1-first-flight 'Wind the line'; ok 'added task-k1-03' 'held by per-ben'
run ben set task-k1-03 --owner per-ana; ok 'handed task-k1-03 over to Ana (per-ana)'
run cora add --project proj-k1-first-flight 'Book the field' --hosted; ok 'added task-k1-04' 'hosted service'
run ana next task-k1-01; ok 'next'
AGENT=fox-1
run ana start task-k1-01; ok 'started task-k1-01'
AGENT=
run ana wait task-k1-01 --on per-ben --on task-k1-04 --why 'Ben has the thread'; ok 'waiting task-k1-01'
run cora wait task-k1-02 --on per-ana --why 'The colour'; ok 'waiting task-k1-02'
run cora free task-k1-02; ok 'freed task-k1-02'
run ben note task-k1-01 'The reel squeaks'; ok 'noted on task-k1-01'
decision=(--about proj-k1-first-flight --date 2026-01-15 --source 'the meeting of 15 January')
run ana propose --part product --standing "${decision[@]}" --words 'blue, please' --means 'The sail is blue'; ok 'proposed'
run ben confirm task-proposal-2026-01-15-the-sail-is-blue; ok 'yes: per-ana, per-ben'
run ben propose --part product --move-to per-cora "${decision[@]}" --words 'two lines' --means 'It has two lines'; ok 'moves proj-k1-first-flight to per-cora'
run cora decide --part hosted "${decision[@]}" --words 'one server' --means 'One server is enough'; ok 'decided'

# ── The export ──────────────────────────────────────────────────────────────

title 'The export'
BASE="$T/base.jsonl.gz.age"
try '[export] export.sh' export_to "$BASE"; ok 'Exported ' ' rows, whole, encrypted for 2 holders, in '
result "$([[ $OUT != *dev-export* && $OUT != *sail* ]] && echo 0 || echo 1)" 'no key and no text in what it prints'
result "$([ "$(stat -c %a "$BASE")" = 600 ] && [ "$(head -c 21 "$BASE")" = age-encryption.org/v1 ] && echo 0 || echo 1)" 'an encrypted file that only its owner can read'
result "$([ "$(compgen -G "$T/base.*")" = "$BASE" ] && echo 0 || echo 1)" 'it wrote this one file only'
open_as ana "$BASE" > "$T/rows.jsonl"
result "$(grep -q 'Sew the sail' "$T/rows.jsonl" && open_as ben "$BASE" | cmp -s - "$T/rows.jsonl" && echo 0 || echo 1)" 'the key of each holder opens it, and it holds the text'
try '[export] export.sh, to the same file' export_to "$BASE"; refused 'is there already'
try '[per-ana] export.sh, with the key of a person' export_with AWORK_EXPORT_KEY=dev-ana "$NOT_THIS"; refused 'takes the key of act-export'
try '[nobody] export.sh, with a key that the server does not know' export_with AWORK_EXPORT_KEY=dev-nobody "$NOT_THIS"
refused 'does not know this key' 'After ten refused keys the server blocks your address for 15 minutes.'
try 'export.sh, to an address where the key would go in clear' export_with AWORK_URL=http://work.example.com "$NOT_THIS"; refused 'AWORK_URL must start with https://'
cp "$T/export.key" "$T/open.key"; chmod 644 "$T/open.key"
try '[export] export.sh, with a key file that others can read' export_with AWORK_EXPORT_KEY_FILE="$T/open.key" "$NOT_THIS"; refused 'mode 600'
seen_in "$T/seen.1"

title 'Who can open the export'
try 'export.sh, with no holder named' export_with AWORK_EXPORT_RECIPIENTS_FILE= "$NOT_THIS"; refused 'set AWORK_EXPORT_RECIPIENTS_FILE' '--not-encrypted'
try 'export.sh, with the holders, to a name for a file that is not encrypted' export_with "$T/not-this.jsonl.gz"; refused 'must end with .jsonl.gz.age'
try 'export.sh, with the holders and --not-encrypted' export_with --not-encrypted "$T/not-this.jsonl.gz"; refused 'it is one of the two'
holders() { printf '%s\n' "$1" > "$T/age/other"; chmod "$2" "$T/age/other"; export_with AWORK_EXPORT_RECIPIENTS_FILE="$T/age/other" "$NOT_THIS"; }
try 'export.sh, with a file of holders that others can change' holders "$(age-keygen -y "$T/age/ana.key")" 666; refused 'that only its owner can change'
try 'export.sh, with a private key among the holders' holders "$(cat "$T/age/ana.key")" 600; refused 'is no public line of age'
result "$([[ $OUT != *SECRET* ]] && echo 0 || echo 1)" 'the private key is not printed'
try 'export.sh, with a public line that is cut' holders age1abc 600; refused 'the export is not encrypted, and no file is written'
try 'export.sh, with a public line of the newer kind beside the older ones' holders "$(cat "$HOLDERS"; age-keygen -y "$T/age/newer.key")" 600
refused "the export is not encrypted, and no file is written. age: error: incompatible recipients: can't mix"
try 'export.sh, with a file of holders that names nobody' holders '# nobody' 600; refused 'holds no public line'
mkdir "$T/no-age"
for program in bash dirname; do ln -s "$(command -v "$program")" "$T/no-age/$program"; done
ln -s "$NODE" "$T/no-age/node"
try 'export.sh, where age is not on the PATH' export_with PATH="$T/no-age" "$NOT_THIS"; refused 'it takes age 1.4.0 or later on the PATH'
printf '#!/bin/sh\nexit 1\n' > "$T/no-age/age"; chmod 700 "$T/no-age/age"
try 'export.sh, where age is there and does not start' export_with PATH="$T/no-age" "$NOT_THIS"; refused 'it takes age 1.4.0 or later on the PATH'

title 'An export that is not whole, that gets no answer, or that stops'
# A server for these: /busy answers 429, and /short counts one row more than it gives.
"$NODE" -e '
  const server = require("node:http").createServer((req, res) => {
    if (req.url.startsWith("/busy")) res.writeHead(429).end();
    else if (req.url.includes("/snapshot")) res.end(JSON.stringify({ graph_manifest_version: 1, datasets: [{ type_name: "Task", entity_count: 2 }] }));
    else res.end("{\"type\":\"Task\"}\n");
  });
  server.listen(0, "127.0.0.1", () => require("node:fs").writeFileSync(process.argv[1], String(server.address().port)));
' "$T/other.port" &
OTHER=$!
until [ -s "$T/other.port" ]; do sleep 0.05; done
OTHER_URL="http://127.0.0.1:$(cat "$T/other.port")"
# An `age` that says when it gets an export, and then takes its time.
mkdir "$T/slow-age"
printf '#!/bin/sh\n[ "$1" = --version ] || { : > "%s"; exec sleep 6; }\n' "$T/encrypts" > "$T/slow-age/age"
chmod 700 "$T/slow-age/age"
SLOW="PATH=$T/slow-age:$TOOLS"
try 'export.sh, when a row is missing' export_with "$SLOW" AWORK_URL="$OTHER_URL/short" "$NOT_THIS"; refused 'the export is not whole. Task: 2 wanted, 1 found'
result "$([ ! -e "$T/encrypts" ] && echo 0 || echo 1)" 'it was counted before the encryption'
MAYBE='If a key of yours was refused several times before this, your address may be blocked for 15 minutes.'
try 'export.sh, when the server answers 429' export_with AWORK_URL="$OTHER_URL/busy" "$NOT_THIS"; refused 'HTTP 429' "$MAYBE"
kill "$OTHER"; wait "$OTHER" 2> /dev/null || true
try 'export.sh, when nothing answers' export_with AWORK_URL="$OTHER_URL" "$NOT_THIS"; refused 'does not answer' "$MAYBE"
mkdir "$T/stopped"
killed() {
  # With `exec`, so that the process of $! is the export itself.
  (exec env -i "$SLOW" HOME="$T/home" AWORK_URL="$URL" AWORK_EXPORT_KEY=dev-export AWORK_EXPORT_RECIPIENTS_FILE="$HOLDERS" \
    ./export.sh "$T/stopped/base.jsonl.gz.age") &
  local export=$! code=0
  for _ in $(seq 200); do [ -e "$T/encrypts" ] && break; sleep 0.05; done
  kill -KILL "$export"
  wait "$export" || code=$?
  return "$code"
}
try 'export.sh, killed while it encrypts' killed; want 137
result "$([ -e "$T/encrypts" ] && [ -z "$(ls -A "$T/stopped")" ] && echo 0 || echo 1)" 'it had begun to encrypt, and it leaves no file'
result "$(compgen -G "$T/not-this*" > /dev/null && echo 1 || echo 0)" 'a refused export leaves no file'
try 'export.sh --not-encrypted, for a test' export_with AWORK_EXPORT_RECIPIENTS_FILE= --not-encrypted "$T/plain.jsonl.gz"; ok ' rows, whole, NOT encrypted, in '
result "$([ "$(stat -c %a "$T/plain.jsonl.gz")" = 600 ] && [ "$(gunzip -c "$T/plain.jsonl.gz" | wc -l)" = "$(wc -l < "$T/rows.jsonl")" ] && echo 0 || echo 1)" 'the same number of rows, in a file that only its owner can read'

title 'The key of the export reads and exports, and changes nothing'
# The rules of the base, asked for each action that the engine knows: its names are in its help.
read -r -d '' -a ACTIONS < <("$OMNIGRAPH" policy explain --help | sed -n 's/^ *- \([a-z-]*\).*/\1/p') || true
may() { # may <actor>: the actions that the rules allow it, with no branch, on main or into main
  local action scope answers
  for action in "${ACTIONS[@]}"; do
    answers=
    for scope in '' --branch=main --target-branch=main; do
      answers+=$(clean "$OMNIGRAPH" policy explain --target "$DATA" --graph work --actor "$1" --action "$action" ${scope:+"$scope"} 2>&1 | grep '^decision: ')
    done
    [[ $answers != *allow* ]] || echo "$action"
  done
}
try "[act-export] what it may do, of ${#ACTIONS[@]} actions" may act-export; ok
result "$([[ ${#ACTIONS[@]} -ge 16 && $OUT == $'read\nexport' ]] && echo 0 || echo 1)" 'read and export, and nothing else'
try '[act-ana] the same question, for a person' may act-ana; ok
result "$([[ $OUT == $'read\nchange\ngraph-list\ninvoke-query' ]] && echo 0 || echo 1)" 'read, change, graph-list and invoke-query'

title 'An export while the persons write'
for i in 1 2 3 4 5 6; do
  awork_as ben add --area kite "Ribbon $i" > "$T/ribbon.$i" 2>&1 || true
done &
WRITER=$!
until [ -s "$T/ribbon.1" ]; do sleep 0.05; done
for i in 1 2 3; do
  try "[export] export.sh, number $i" export_to "$T/busy-$i.jsonl.gz.age"; ok ' rows, whole, encrypted for 2 holders, in '
done
wait "$WRITER"
# One state of the base: each Task with the person who holds it and the person who added it.
kinds() { open_as ana "$1" | grep -c "$2" || true; }
for i in 1 2 3; do
  tasks=$(kinds "$T/busy-$i.jsonl.gz.age" '^{"type":"Task"')
  result "$([ "$tasks" -gt 6 ] && [ "$tasks" = "$(kinds "$T/busy-$i.jsonl.gz.age" '^{"edge":"TaskRaisedByPerson"')" ] && echo 0 || echo 1)" "number $i holds whole Tasks only ($tasks)"
done
stop_server

# ── The restore ─────────────────────────────────────────────────────────────

title 'The actor of the export cannot change the shape'
cp -r graph "$T/shape"
sed -i 's/^    part: enum(product, hosted, team)?$/&\n    colour: String?/' "$T/shape/schema.pg"
apply_as() {
  local code=0
  clean "$OMNIGRAPH" cluster apply --target "$DATA" --config "$T/shape" --as "$1" --json > "$T/shape.out" 2>&1 || code=$?
  grep -E '^ *"(message|status)": ' "$T/shape.out" || true
  return "$code"
}
try '[export] cluster apply, with one more field' apply_as act-export; refused 'denied'
try '[act-admin-ana] the same' apply_as act-admin-ana; ok '"status": "complete"'

title 'What a restore refuses'
FIRST=$DATA
DATA="$T/data-2"
make_base
start_server
try 'restore.sh, while a server runs on the base' restore_from "$BASE" "$DATA"; refused 'the base is locked' 'stop its server first'
stop_server
try 'restore.sh, with the key of a third person' restore_with AWORK_RESTORE_IDENTITY_FILE="$T/age/cora.key" "$BASE" "$DATA"; refused 'does not open the file'
cp "$T/age/ana.key" "$T/age/open.key"; chmod 640 "$T/age/open.key"
try 'restore.sh, with a private key that others can read' restore_with AWORK_RESTORE_IDENTITY_FILE="$T/age/open.key" "$BASE" "$DATA"; refused 'mode 600'
try 'restore.sh, with no private key' restore_with AWORK_RESTORE_IDENTITY_FILE= "$BASE" "$DATA"; refused 'the file is encrypted: set AWORK_RESTORE_IDENTITY_FILE'
try 'restore.sh, with a file that holds no private key' restore_with AWORK_RESTORE_IDENTITY_FILE="$T/export.key" "$BASE" "$DATA"; refused 'holds no private key'
result "$([[ $OUT != *dev-export* ]] && echo 0 || echo 1)" 'what the file holds is not printed'
try 'restore.sh, with no admin named' restore_with AWORK_ADMIN= "$BASE" "$DATA"; refused 'set AWORK_ADMIN'
try 'restore.sh, with the actor of a person' restore_with AWORK_ADMIN=act-ana "$BASE" "$DATA"; refused 'act-ana is no admin of this base'
head -c "$(($(stat -c %s "$BASE") / 2))" "$BASE" > "$T/cut.age"
try 'restore.sh, with a file that is cut' restore_from "$T/cut.age" "$DATA"; refused 'it is cut or broken'
head -c "$(($(stat -c %s "$T/plain.jsonl.gz") / 2))" "$T/plain.jsonl.gz" > "$T/cut.gz"
try 'restore.sh, with a file that is cut and not encrypted' restore_from "$T/cut.gz" "$DATA"; refused 'no whole gzip'
: > "$T/empty.gz"
try 'restore.sh, with an empty file' restore_from "$T/empty.gz" "$DATA"; refused 'no whole gzip'
head -c 5000 "$T/rows.jsonl" | gzip > "$T/cut-inside.gz"
try 'restore.sh, with rows that were cut before they were packed' restore_from "$T/cut-inside.gz" "$DATA"; refused 'the last row is cut'
try 'restore.sh, into the first base, which holds the work' restore_from "$BASE" "$FIRST"; refused 'the base is not empty'
result "$([ "$(lock_of "$FIRST")" = null ] && [ "$(lock_of "$DATA")" = null ] && echo 0 || echo 1)" 'no lock is left on the two bases'

title 'The restore'
try 'restore.sh, into the empty base, by act-admin-ana with the key of the first holder' restore_from "$BASE" "$DATA"; ok 'Restored ' 'the same counts as in the file' 'The lock is free'
result "$([[ $OUT != *sail* ]] && echo 0 || echo 1)" 'no text in what it prints'
try 'restore.sh, a second time' restore_from "$BASE" "$DATA"; refused 'the base is not empty'
start_server
try '[export] export.sh, of the second base' export_to "$T/second.jsonl.gz.age"; ok ' rows, whole, encrypted for 2 holders, in '
LC_ALL=C sort "$T/rows.jsonl" > "$T/rows.1"
open_as ben "$T/second.jsonl.gz.age" | LC_ALL=C sort > "$T/rows.2"
result "$(cmp -s "$T/rows.1" "$T/rows.2" && echo 0 || echo 1)" "both bases are the same, row for row ($(wc -l < "$T/rows.1") and $(wc -l < "$T/rows.2") rows)"
seen_in "$T/seen.2"
result "$([ -s "$T/seen.1" ] && cmp -s "$T/seen.1" "$T/seen.2" && echo 0 || echo 1)" "the persons see the same, also with a mark of awork new from before the export ($(wc -l < "$T/seen.1") lines)"

title 'The other admin, with the key of the other holder'
SECOND=$DATA
DATA="$T/data-3"
ADMIN=act-admin-ben make_base
try 'restore.sh, into a third base' restore_with AWORK_ADMIN=act-admin-ben AWORK_RESTORE_IDENTITY_FILE="$T/age/ben.key" "$BASE" "$DATA"; ok 'Restored ' 'The lock is free'
clean "$OMNIGRAPH" export --target "$DATA" --graph work --branch main 2> /dev/null | LC_ALL=C sort > "$T/rows.3"
result "$(cmp -s "$T/rows.1" "$T/rows.3" && echo 0 || echo 1)" 'the third base is the same, row for row'

title 'A file that the engine refuses'
DATA="$T/data-4"
make_base
sed 's/"status":"waiting"/"status":"asleep"/' "$T/rows.jsonl" | gzip > "$T/wrong.gz"
try 'restore.sh, with a status that no Task can have' restore_from "$T/wrong.gz" "$DATA"; refused 'the engine refused the load' 'make a new empty one'
result "$([[ $(lock_of "$DATA") == '"'* && $OUT != *sail* ]] && echo 0 || echo 1)" 'the lock stays, so no server starts on it, and no text is printed'
DATA=$SECOND

title 'The work goes on in the second base'
run cora task-k1-03; ok 'held by: per-ana' 'added by: per-ben'
run cora task-k1-01; ok 'started by: fox-1' 'status: waiting' 'waits on: per-ben' 'per-ben: The reel squeaks' 'Sew it 🪁'
run cora nt-dec-2026-01-15-the-sail-is-blue; ok 'Ana (per-ana)' 'Ben (per-ben)' 'part: product, standing'
run ben next task-k1-03; refused 'held by Ana (per-ana)'
run cora task-k1-04; ok 'hosted service: only its holder hands it over'
run ana propose --part product --about task-k1-04 --move-to per-ana --date 2026-01-15 --source 'the field' --words 'x' --means 'Ana books it'
refused 'task-k1-04 belongs to the hosted service: only Cora (per-cora) hands it over.'
AGENT=fox-2
run ana start task-k1-01; refused 'already started (waiting) by the agent fox-1'
AGENT=
run ben confirm task-proposal-2026-01-15-it-has-two-lines; refused 'per-ben already said yes'
run cora confirm task-proposal-2026-01-15-it-has-two-lines; ok 'yes: per-ben, per-cora' 'moves proj-k1-first-flight to per-cora'
run ben set proj-k1-first-flight --owner per-cora --by-decision nt-dec-2026-01-15-it-has-two-lines; ok 'moved proj-k1-first-flight from Ana (per-ana) to Cora (per-cora)'
run ben add --project proj-k1-first-flight 'Tie the knot'; ok 'added task-k1-05'
run cora note task-k1-03 'It is 30 metres'; ok 'noted on task-k1-03'
run ana free task-k1-01; ok 'freed task-k1-01' '-> in_progress'
run ana new --since "$MARK"; ok 'task-k1-03  handed to you by per-ben' 'per-cora noted on task-k1-03: It is 30 metres' 'per-ben noted on task-k1-01: The reel squeaks'
run ana find knot; ok 'task-k1-05'

finish

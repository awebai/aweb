#!/usr/bin/env bash
# The proof of the shared base: an empty base in a throwaway folder, a server on a local port with
# a dev key for each of three invented persons, and the work of these persons through `awork`.
# It prints each command and its result, and ends with 0 only when all are as expected. Then it
# stops the server and removes the folder. It touches nothing else.
#
#   ./run-test.sh
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/test-base.sh"
source "$(dirname "${BASH_SOURCE[0]}")/test-checks.sh"

# ── The run ─────────────────────────────────────────────────────────────────

title 'The person comes from the key'
run ana me;  ok 'Ana (per-ana)'
run ben me;  ok 'Ben (per-ben)'
run cora me; ok 'Cora (per-cora)' 'holds the hosted service'
run nobody me; refused 'the server refuses this key'

title 'Ana works on a Task, and waits on Ben'
run ana project add --area kite 'First flight' --outcome 'It flies for a minute'
ok 'added proj-k1-first-flight' 'held by per-ana'
run ana add --project proj-k1-first-flight 'Sew the sail'
ok 'added task-k1-01 [inbox]' 'held by per-ana'
run ana next task-k1-01;  ok 'next task-k1-01'
AGENT=fox-1
run ana start task-k1-01; ok 'started task-k1-01 (in_progress) by fox-1'
AGENT=
run ana step task-k1-01 'Cut the cloth' --about 'Two metres'; ok 'Cut the cloth'
printf 'Lead: Ana\n\n- [x] Cut the cloth\n  Two metres\n- [ ] Sew the edges\n' > "$T/text.md"
run ana text task-k1-01 --body-file "$T/text.md"; ok 'task-k1-01'
run ana task-k1-01; ok 'Sew the edges' 'held by: per-ana' 'added by: per-ana' 'status: in_progress'
run ana wait task-k1-01 --on per-ben --why 'Ben has the thread'; ok 'waiting task-k1-01 on per-ben'
run ben needs; ok 'Waits for Ben (per-ben)' 'task-k1-01' 'waits on you (Ben has the thread)' 'Sew the sail'
run ana start task-k1-01; refused 'already started (waiting) by the agent fox-1'
run ana free task-k1-01; ok 'freed task-k1-01' '-> in_progress'
run ben needs; ok 'Nothing waits for Ben (per-ben)'
run ana done task-k1-01 --proof https://example.com/sail; refused '1 open plan line'
printf 'Lead: Ana\n\n- [x] Cut the cloth\n  Two metres\n- [x] Sew the edges\n' > "$T/text.md"
run ana text task-k1-01 --body-file "$T/text.md"; ok 'task-k1-01'
run ana done task-k1-01 --proof https://example.com/sail; ok 'done task-k1-01' 'https://example.com/sail'

title 'Ben adds a Task that Cora does'
run ben add --project proj-k1-first-flight 'Paint the tail' --for per-cora
ok 'added task-k1-02' 'held by per-ben'
run cora needs; ok 'Waits for Cora (per-cora)' 'task-k1-02' 'yours to do [inbox]' 'Paint the tail'
run ana --area kite; ok 'Needs Cora (per-cora)' 'task-k1-02'

title 'Ben adds a Task that Cora holds: only Cora says next, and only Cora starts it'
run ben add --project proj-k1-first-flight 'Book the field' --owner per-cora
ok 'added task-k1-03' 'held by per-cora'
run ben next task-k1-03; refused 'Cora (per-cora)' 'awork propose-next task-k1-03'
run ben propose-next task-k1-03; ok 'task-k1-03'
run cora needs; ok 'task-k1-03' 'added for you by per-ben, not started [inbox]' 'proposed for next by per-ben'
run cora next task-k1-03; ok 'next task-k1-03'
run ana task-k1-03; ok 'held by: per-cora' 'added by: per-ben' 'proposed for next by: per-ben'
run ben start task-k1-03; refused 'held by Cora (per-cora)'
AGENT=owl-1
run cora start task-k1-03; ok 'started task-k1-03 (in_progress) by owl-1'
AGENT=owl-2
run cora start task-k1-03; refused 'already started' 'the agent owl-1 of Cora (per-cora)' '--take-over'
run cora start task-k1-03 --take-over; ok 'took over task-k1-03' 'from owl-1 to owl-2'
AGENT=
run cora next task-k1-03; refused 'already started by the agent owl-2'
run ben start task-k1-03 --take-over; refused 'held by Cora (per-cora)'
run cora task-k1-03; ok 'started by: owl-2'

title 'The holder hands a Task over'
run ben add --project proj-k1-first-flight 'Wind the line'; ok 'added task-k1-04' 'held by per-ben'
run ana set task-k1-04 --owner per-ana; refused "held by Ben (per-ben). Only the holder's key writes on it"
run ben set task-k1-04 --owner per-ana; ok 'handed task-k1-04 over to Ana (per-ana)'
run ana needs; ok 'task-k1-04' 'handed to you by per-ben, not started [inbox]'
run ben next task-k1-04; refused 'held by Ana (per-ana)'
run cora set task-k1-03 --owner per-ben; refused 'started by the agent owl-2'
run ana set proj-k1-first-flight --owner per-ben; ok 'handed proj-k1-first-flight over to Ben (per-ben)'
run ana set proj-k1-first-flight --owner per-ana; refused 'held by Ben (per-ben)'
run cora proj-k1-first-flight; ok 'held by: per-ben'

title 'A decision on the product needs the yes of two persons'
WHY="${T:?}/why.md"
printf 'Why: we see it from far\nPlan: one pot of paint\nWith a no: it stays white\n' > "$WHY"
decision=(--about proj-k1-first-flight --date 2026-01-15 --source 'the meeting of 15 January')
run ana decide --part product "${decision[@]}" --words 'blue, please' --means 'The sail is blue'
refused 'the yes of two persons'
run ana propose --part product --standing "${decision[@]}" --words 'blue, please' --means 'The sail is blue' --body-file "$WHY"
ok 'proposed task-proposal-2026-01-15-the-sail-is-blue' 'yes: per-ana'
run ana confirm task-proposal-2026-01-15-the-sail-is-blue; refused 'per-ana already said yes'
run ben needs; ok 'task-proposal-2026-01-15-the-sail-is-blue' 'needs your yes or no (product, proposed by per-ana)' 'Why: we see it from far' 'With a no: it stays white'
run ben new; ok 'Waits for you, Ben (per-ben)' 'Why: we see it from far' 'Plan: one pot of paint' 'With a no: it stays white'
run ben task-proposal-2026-01-15-the-sail-is-blue; ok 'about: proj-k1-first-flight' 'Why: we see it from far' 'it binds nobody before the yes of a second person'
run ben confirm task-proposal-2026-01-15-the-sail-is-blue
ok 'nt-dec-2026-01-15-the-sail-is-blue' 'yes: per-ana, per-ben'
run cora nt-dec-2026-01-15-the-sail-is-blue; ok 'Ana (per-ana)' 'Ben (per-ben)' 'part: product, standing' 'about: proj-k1-first-flight' 'With a no: it stays white'
run cora confirm task-proposal-2026-01-15-the-sail-is-blue; refused 'already done'

title 'A decision on the hosted service needs the yes of the one person who holds it'
run ben decide --part hosted "${decision[@]}" --words 'on Monday' --means 'It moves on Monday'
refused 'Cora (per-cora) holds the hosted service'
run ben propose --part hosted "${decision[@]}" --words 'on Monday' --means 'It moves on Monday'
ok 'it needs the yes of Cora (per-cora)'
run ana confirm task-proposal-2026-01-15-it-moves-on-monday; ok 'stays a proposal until Cora (per-cora)'
run cora confirm task-proposal-2026-01-15-it-moves-on-monday; ok 'nt-dec-2026-01-15-it-moves-on-monday'
run cora decide --part hosted "${decision[@]}" --words 'one server' --means 'One server is enough'
ok 'decided nt-dec-2026-01-15-one-server-is-enough' 'yes: per-cora'

title 'A choice inside the work of one team needs one yes'
team=(--about task-k1-02 --date 2026-01-15 --source 'the work on the tail')
run ana propose --part team "${team[@]}" --words 'red' --means 'The tail is red'; refused 'awork decide --part team'
run ben decide --part team "${team[@]}" --words 'red' --means 'The tail is red'
ok 'decided nt-dec-2026-01-15-the-tail-is-red (about task-k1-02, part team, yes: per-ben)'
run ana task-k1-02; ok 'nt-dec-2026-01-15-the-tail-is-red'

title 'What is new for a person: awork new'
mark() { printf '%s\n' "$OUT" | sed -n 's/^Mark: //p'; }
run ana new; ok 'Waits for you, Ana (per-ana)' 'task-k1-04' 'In the last 24 hours' 'per-ben said yes to task-proposal-2026-01-15-the-sail-is-blue'
MARK=$(mark)
run ana new --since "$MARK"; ok 'task-k1-04' 'Mark: '
result "$([[ $OUT == *'Since your last mark'* ]] && echo 1 || echo 0)" 'nothing since the mark'
run ana add --project proj-k1-first-flight 'Test the reel'; ok 'added task-k1-05' 'held by per-ana'
run ana wait task-k1-05 --on task-k1-03 --why 'It needs the field'; ok 'waiting task-k1-05 on task-k1-03'
run ben note task-k1-05 'The reel squeaks'; ok 'noted on task-k1-05 by per-ben'
run ben note task-k1-05 'The reel squeaks'; ok 'no change'
run ben add --project proj-k1-first-flight 'Oil the reel' --owner per-ana; ok 'added task-k1-06' 'held by per-ana'
run cora done task-k1-03 --proof https://example.com/field; ok 'done task-k1-03'
run ana propose --part product "${decision[@]}" --words 'two lines' --means 'It has two lines'; ok 'proposed'
run ben refuse task-proposal-2026-01-15-it-has-two-lines --said 'one is enough'; ok 'refused'
noon=(--date 2026-01-15 --source 'the field' --words 'at noon')
run cora decide --part team --about task-k1-05 "${noon[@]}" --means 'It is ours at noon'
refused 'Ana (per-ana) holds task-k1-05, so it is not a choice of your team alone' 'awork propose --part product' 'awork note task-k1-05'
run ben decide --part team --about task-k1-06 "${noon[@]}" --means 'The reel gets oil at noon'; ok 'decided'
run ana new --since "$MARK"
ok 'task-k1-06  added for you by per-ben, not started [inbox]: Oil the reel' 'Since your last mark' \
  'per-ben noted on task-k1-05: The reel squeaks' 'per-cora: task-k1-03 is done, and task-k1-05 waits for it' \
  'per-ben said no to task-proposal-2026-01-15-it-has-two-lines' 'per-ben decided on task-k1-06: The reel gets oil at noon'
MARK=$(mark)
run ana new --since "$MARK"; ok 'task-k1-06' 'Mark: '
result "$([[ $OUT == *'Since your last mark'* ]] && echo 1 || echo 0)" 'nothing since the second mark'
run ana task-k1-05; ok 'Notes' 'per-ben: The reel squeaks'
run ben new; ok 'In the last 24 hours' 'per-cora said yes to task-proposal-2026-01-15-it-moves-on-monday'
MARK=$(mark)
run ben new --since "$MARK"; ok 'Nothing new for Ben (per-ben).' 'Mark: '

title 'A program reads one thing'
run ana item task-k1-01 --json; ok '"kind": "task"' '"state": "done"' '"waitsForPerson": false' '"name": "Cut the cloth"' '"description": "Two metres"'
run ana item task-k9-99 --json; refused 'cannot tell'

title 'On a Task, only the key of its holder writes'
# only_ana <verb> <slug> <more>: Ben is refused, then Ana passes.
only_ana() {
  run ben "$@"; refused "$2 is held by Ana (per-ana). Only the holder's key writes on it." 'What you can do:' "awork set $2 --owner <person> --by-decision <decision>"
  run ana "$@"; ok
}
run ana project add --area kite 'Night flight'; ok 'added proj-k2-night-flight'
run ana add --project proj-k2-night-flight 'Fix the lamp'; ok 'added task-k2-01'
only_ana step task-k2-01 'Buy a lamp'
only_ana text task-k2-01 --body 'A lamp for the tail'
run ana task-k2-01; ok 'A lamp for the tail'
only_ana set task-k2-01 --due 2026-02-01
only_ana set task-k2-01 --remind-at 2026-02-01T09:00:00Z
only_ana set task-k2-01 --kind errand
only_ana set task-k2-01 --for per-cora
only_ana set task-k2-01 --from nt-dec-2026-01-15-the-sail-is-blue
only_ana set task-k2-01 --project none
only_ana set task-k2-01 --project proj-k2-night-flight
only_ana urgent task-k2-01 --said 'tonight'
only_ana urgent task-k2-01 --off --said 'tomorrow is fine'
only_ana next task-k2-01
only_ana start task-k2-01
only_ana wait task-k2-01 --on per-ben --why 'Ben has the lamp'
only_ana free task-k2-01
only_ana done task-k2-01 --proof https://example.com/lamp
run ana add --project proj-k2-night-flight 'Carry the lamp'; ok 'added task-k2-02'
only_ana drop task-k2-02 --why 'it is light'
run ana add --project proj-k2-night-flight 'Hold the lamp'; ok 'added task-k2-03'
only_ana set task-k2-03 --owner per-cora
run ana text task-k2-03 --body 'x'; refused 'held by Cora (per-cora)'
run ben note task-k2-03 'It is heavy'; ok 'noted on task-k2-03'
run ben propose-next task-k2-03; ok 'proposed task-k2-03 for next'
run cora drop task-k2-03 --why 'it stands alone'; ok 'dropped'

title 'On a Project the same, but everybody adds a Task of their own to it'
run ben add --project proj-k2-night-flight 'Look at the moon'; ok 'added task-k2-04' 'held by per-ben'
run ben done task-k2-04 --proof https://example.com/moon; ok 'done'
only_ana text proj-k2-night-flight --outcome 'It flies in the dark'
only_ana urgent proj-k2-night-flight --said 'this week'
only_ana urgent proj-k2-night-flight --off --said 'next week'
only_ana wait proj-k2-night-flight --on proj-k1-first-flight --why 'first by day'
only_ana free proj-k2-night-flight
only_ana pause proj-k2-night-flight --why 'rain'
only_ana resume proj-k2-night-flight
only_ana done proj-k2-night-flight
run ana project add --area kite 'Third flight'; ok 'added proj-k3-third-flight'
only_ana drop proj-k3-third-flight --why 'two are enough'
run ben pause area-kite --why 'winter'; ok 'paused area-kite'
run cora resume area-kite; ok 'resumed area-kite'

title 'The holder is away: a decision of two persons moves the Task'
run ana add --area kite 'Fly at noon'; ok 'added task-kite-01' 'held by per-ana'
run ana next task-kite-01; ok 'next'
AGENT=fox-1
run ana start task-kite-01; ok 'started'
AGENT=
run ben set task-kite-01 --owner per-ben
refused 'awork note task-kite-01 ' 'awork propose-next task-kite-01 ' 'awork set task-kite-01 --owner <person>' 'awork propose --part product --about task-kite-01 --move-to <person> ' '--by-decision <decision>'
noon=(--about task-kite-01 --date 2026-01-15 --source 'the field')
by() { run "$1" set task-kite-01 --owner "$2" --by-decision "$3"; }
by ben per-ben nt-dec-2026-01-15-the-sail-is-blue; refused 'is about proj-k1-first-flight, not about task-kite-01'
run cora decide --part hosted "${noon[@]}" --words 'x' --means 'The server is warm'; ok 'decided'
by ben per-ben nt-dec-2026-01-15-the-server-is-warm; refused 'is of the part hosted'
run ana decide --part team "${noon[@]}" --words 'x' --means 'Our team has time'; ok 'decided'
by ben per-ben nt-dec-2026-01-15-our-team-has-time; refused 'is of the part team'
run ben propose --part product "${noon[@]}" --words 'yes' --means 'Noon is the best time'; ok 'proposed'
run cora confirm task-proposal-2026-01-15-noon-is-the-best-time; ok 'yes: per-ben, per-cora'
by ben per-ben nt-dec-2026-01-15-noon-is-the-best-time; refused 'does not name a new holder'
run ben propose --part product "${noon[@]}" --move-to per-ben --words 'I can' --means 'Ben flies at noon'; ok 'proposed' 'moves task-kite-01 to per-ben'
run cora new; ok 'needs your yes or no (product, proposed by per-ben): Ben flies at noon' 'moves task-kite-01 to per-ben'
run cora task-proposal-2026-01-15-ben-flies-at-noon; ok 'moves task-kite-01 to per-ben'
by ben per-ben task-proposal-2026-01-15-ben-flies-at-noon; refused 'is a proposal'
run cora confirm task-proposal-2026-01-15-ben-flies-at-noon
ok 'yes: per-ben, per-cora' 'awork set task-kite-01 --owner per-ben --by-decision nt-dec-2026-01-15-ben-flies-at-noon'
run ana nt-dec-2026-01-15-ben-flies-at-noon; ok 'moves task-kite-01 to per-ben'
by cora per-cora nt-dec-2026-01-15-ben-flies-at-noon; refused 'moves task-kite-01 to per-ben, not to per-cora'
by cora per-ben nt-dec-2026-01-15-ben-flies-at-noon
ok 'moved task-kite-01 from Ana (per-ana) to Ben (per-ben)' 'the agent fox-1 of Ana (per-ana) had started it: it is not started now [next]'
run ben task-kite-01; ok 'held by: per-ben' 'can start (next)' 'per-cora: Moved from Ana (per-ana) to Ben (per-ben) by the decision nt-dec-2026-01-15-ben-flies-at-noon'
AGENT=fox-1
run ana done task-kite-01 --proof https://example.com/noon; refused 'held by Ben (per-ben)'
AGENT=owl-1
run ben start task-kite-01; ok 'started task-kite-01 (in_progress) by owl-1'
AGENT=
run ben set task-kite-01 --by-decision nt-dec-2026-01-15-ben-flies-at-noon
want 2 'usage: awork set <task|project> --owner <person> [--by-decision <decision>]'
run ben add --area kite 'Fly at night'; ok 'added task-kite-02'
run ana propose --part product --about task-kite-02 --move-to ana --date 2026-01-15 --source 'the field' --words 'x' --means 'Ana flies at night'; ok 'moves task-kite-02 to per-ana'
run cora confirm task-proposal-2026-01-15-ana-flies-at-night; ok 'confirmed'
run ana set task-kite-02 --owner ana --by-decision nt-dec-2026-01-15-ana-flies-at-night; ok 'moved task-kite-02 from Ben (per-ben) to Ana (per-ana)'
run ana set task-kite-02 --owner ben; ok 'handed task-kite-02 over to Ben (per-ben)'
run ana set task-kite-02 --owner ana --by-decision nt-dec-2026-01-15-ana-flies-at-night; refused 'moved the holder of task-kite-02 already'

title 'What belongs to the hosted service: no decision moves it'
run ben add --area kite 'Warm the server' --hosted; refused 'so Cora (per-cora) holds it' '--owner per-cora'
run ben add --area kite 'Warm the server' --hosted --owner cora; ok 'added task-kite-03' 'held by per-cora, hosted service'
server=(--part product --about task-kite-03 --date 2026-01-15 --source 'the field')
run ben propose "${server[@]}" --move-to ben --words 'x' --means 'Ben warms it'; refused 'task-kite-03 belongs to the hosted service: only Cora (per-cora) hands it over.'
run cora set task-kite-03 --hosted no; ok 'task-kite-03 does not belong to the hosted service'
run ben propose "${server[@]}" --move-to ben --words 'x' --means 'Ben warms it'; ok 'moves task-kite-03 to per-ben'
run ana confirm task-proposal-2026-01-15-ben-warms-it; ok 'yes: per-ben, per-ana'
run ana set task-kite-03 --hosted yes; refused 'held by Cora (per-cora)'
run cora set task-kite-03 --hosted yes; ok 'task-kite-03 belongs to the hosted service'
run ben set task-kite-03 --owner ben --by-decision nt-dec-2026-01-15-ben-warms-it; refused 'task-kite-03 belongs to the hosted service: only Cora (per-cora) hands it over.'
run ana task-kite-03; ok 'held by: per-cora' 'hosted service: only its holder hands it over'
run cora set task-kite-03 --owner ben; refused 'awork set task-kite-03 --hosted no'

title 'A new decision ends an old one, with the yes of two persons'
sail=nt-dec-2026-01-15-the-sail-is-blue
run cora decide --part hosted "${decision[@]}" --words 'red' --means 'The sail is red' --replaces "$sail"; refused "$sail is of the part product, and this one is of the part hosted"
run ben propose --part product "${decision[@]}" --words 'red' --means 'The sail is red' --replaces "$sail"; ok "replaces $sail"
run cora new; ok 'needs your yes or no (product, proposed by per-ben): The sail is red' "replaces $sail"
run cora task-proposal-2026-01-15-the-sail-is-red; ok "replaces $sail"
run cora confirm task-proposal-2026-01-15-the-sail-is-red; ok 'yes: per-ben, per-cora' "it replaces $sail"
run ana "$sail"; ok 'archived: true' 'Replaced by' 'nt-dec-2026-01-15-the-sail-is-red'

title 'Two writes at the same instant'
run ana add --project proj-k1-first-flight 'Tie the knot'; ok 'task-k1-07'
run ana next task-k1-07; ok 'next'
printf '\n[per-ana, 4 agents at one instant] awork start task-k1-07\n'
for i in 1 2 3 4; do
  { code=0; awork_as ana start task-k1-07 > "$T/start.$i" 2>&1 || code=$?; echo "$code" > "$T/start.$i.code"; } &
  PIDS[i]=$!
done
wait "${PIDS[@]}"
cat "$T"/start.[1-4] | sed 's/^/    /'
result "$([ "$(cat "$T"/start.*.code | sort | tr -d '\n')" = 0111 ] && echo 0 || echo 1)" 'one start that passes, three that are refused'

printf '\n[three persons, 9 at one instant] awork add\n'
PERSONS=(ana ben cora)
for i in 1 2 3 4 5 6 7 8 9; do
  awork_as "${PERSONS[i % 3]}" add --project proj-k1-first-flight "Ribbon $i" > "$T/add.$i" 2>&1 &
  PIDS[i]=$!
done
for i in 1 2 3 4 5 6 7 8 9; do wait "${PIDS[i]}" || true; done
cat "$T"/add.[1-9] | sed 's/^/    /'
awork_as ana find ribbon --json > "$T/found"
FOUND=$("$NODE" -e 'const t = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8")).tasks; console.log(new Set(t.map((x) => x.slug)).size, new Set(t.map((x) => x.name)).size)' "$T/found")
result "$([ "$FOUND" = '9 9' ] && echo 0 || echo 1)" "9 Tasks with 9 slugs and none lost (found: $FOUND)"

finish

#!/usr/bin/env bash
# What a program that is no agent does with a seat of its own, from the first
# command to the last (docs/program-seats.md). TestProgramSeatProof runs it in
# the test stack: an organisation with a person, an agent named "agent" and a
# team "main", all made for the test. Each command is printed with its answer
# and its exit code.
#
#   AWEB    the client to run
#   PERSON  the test person's name in the team
#   HUMAN   the flags by which the test person reads their own mail
#   IN      a thread that the agent started
set -uo pipefail

say() { printf '\n== %s\n' "$*"; }
run() {
  printf '$ aweb %s\n' "$*"
  local out status
  out=$("$AWEB" "$@" 2>&1)
  status=$?
  printf '%s\n[exit %s]\n' "$out" "$status"
}

say "make the seat"
run program add reminders --team main --json
seat="$PWD/programs/reminders/.aweb-standing-seat"

if [ ! -d "$seat" ]; then
  say "no seat was made: this client has no such command"
  exit 3
fi

say "make it again: nothing is made"
run program add reminders --team main --json

say "the name of a person or an agent is refused: a program must not read as somebody else"
run program add "$PERSON" --team main --json
run program add agent --team main --json

say "its folder, its identity home and its key are for this user alone"
stat -c '%a %n' programs/reminders "$seat" "$seat/signing.key" | sed "s|$PWD/||"

say "send one mail to the person"
first=11111111-1111-4111-8111-111111111111
run --identity-home "$seat" mail send --to "$PERSON" --subject Reminders --body "Water the plants" --message-id "$first" --json

say "send it again with the same message ID: sent_before, and nothing is sent"
sleep 1
run --identity-home "$seat" mail send --to "$PERSON" --subject Reminders --body "Water the plants" --message-id "$first" --json

say "read the thread that it started, and send the next reminder into it"
threads=$("$AWEB" --identity-home "$seat" mail threads --started --json) || exit 1
printf '$ aweb --identity-home %s mail threads --started --json\n%s\n' "$seat" "$threads"
thread=$(printf '%s' "$threads" | sed -n 's/.*"conversation_id":"\([0-9a-f-]*\)".*/\1/p')
run --identity-home "$seat" mail send --conversation-id "$thread" --body "Call the bank" --message-id 22222222-2222-4222-8222-222222222222 --json

say "what the person has: one thread with two mails"
# shellcheck disable=SC2086 # HUMAN is several flags.
"$AWEB" mail show --conversation-id "$thread" $HUMAN --json 2>/dev/null |
  grep -o '"from_alias":"[^"]*"\|"body":"[^"]*"'

say "each other command is refused with one code"
for command in \
  "mail inbox" "mail threads" "mail show --conversation-id $thread" "mail reply $first --body Hello" \
  "mail ask --subject Which --body Which --choice This --choice That" \
  "mail state working --conversation-id $thread" "mail resolve $thread" \
  "chat send-and-leave $PERSON --body Hello" \
  "spawn agent" "status" "retire agent" "program remove reminders" "org show" "id team members" "who"; do
  # shellcheck disable=SC2086 # The words of one command.
  run --identity-home "$seat" $command --json
done

say "also when the seat is chosen by the environment, and after --"
for command in "status" "-- status" "-- program add second" "-- spawn agent" "-- an-app run"; do
  # shellcheck disable=SC2086 # The words of one command.
  AWEB_STANDING_IDENTITY_HOME="$seat" run $command --json
done

say "and so is a mail to anybody else, into another thread, as the person, or with a state"
run --identity-home "$seat" mail send --to agent --subject Hello --body Hello --json
run --identity-home "$seat" mail send --conversation-id "$IN" --body Hello --json
run --identity-home "$seat" mail send --to "$PERSON" --subject Hello --body Hello --human --json
run --identity-home "$seat" mail send --conversation-id "$thread" --body "state: working" --json

say "aweb status names no program; aweb program list does"
"$AWEB" status --json | tr -d ' \n' | grep -o '"agents":\[[^]]*\]'
run program list

say "end it: its membership ends, and its folder and key are deleted"
run program remove reminders --json
run --identity-home "$seat" mail send --to "$PERSON" --subject Reminders --body "Too late" --json
run program list

#!/usr/bin/env bash
# thread-scenarios.sh: every thread act of the aweb client, run against the
# real service between two scratch agents, A and B, with PASS or FAIL for
# each check. A sends; B is the other side and plays "the person" of each
# thread. The scenarios are those of Task task-d13-21; the doc is
# docs/contributing.md, "Thread scenarios".
#
#   scripts/thread-scenarios.sh --aweb <aweb executable> \
#     --a-home <A's identity home> --b-home <B's identity home> \
#     --a-name <A's name> --b-name <B's name> \
#     [--with-lifecycle --dir <organisation's folder> --soul <soul> \
#      [--team <team>] [--launch-config <name>]] [--only <n>]
#
# Mail goes only between A and B, and, with --with-lifecycle, from A to the
# scratch agent that the script spawned itself. Both names must start with
# "scratch-", and neither may be "joan". The spawned agent runs its soul's own
# rules, and its person is the organisation's person: the soul must start no
# mail, thread, attention claim or agent by itself, and the caller answers for
# that choice. So --soul must be on the script's list QUIET_SOULS, of souls
# whose own text was read and found quiet. The list holds one soul,
# scratch-quiet (its comment says why); any other soul is refused. After a
# kill -9 nothing is cleaned up: the doc says how to do it by hand.
#
# The script prints no key and no file of an identity home. Each check is
# PASS, FAIL, or NEEDS-PERSON: a check that only the person of A can make
# (mail ask asks only that person, and a line is hidden only in a thread that
# a person is in), not run, listed apart, and covered by the tests that the
# doc names. COVERED is a check that the script cannot make (an agent in a
# turn, a fault of the service between two mails of one command): not run,
# listed apart, and covered by the repository's test that the line names. Exit: 0 when no check failed, 1 when one failed,
# 2 when the run was refused before its first mail, 3 when no check failed
# but a step outside the client failed (an ERROR line: a step of the script
# itself, or an answer 5xx of the service; not the client's fault, but the run
# proves less). NEEDS-PERSON and COVERED do not change the exit. A FAIL always means
# that the client did a wrong thing.

set -uo pipefail

CMD_TIMEOUT=180      # seconds, for one command of the client
LC_TIMEOUT=900       # seconds, for one spawn, stop, start, refresh or retire
RUN_WAIT=240         # seconds, for an agent to run after a spawn or a start
WAKE_WAIT=300        # seconds, for a woken agent to take a mail
STOPPED_WAIT=15      # seconds that a mail to a stopped agent must stay unread

usage() {
  awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
}

refuse() {
  printf 'thread-scenarios: refused: %s\n' "$1" >&2
  exit 2
}

# --- Arguments ---------------------------------------------------------------

AWEB='' A_HOME='' B_HOME='' A_NAME='' B_NAME=''
LIFECYCLE=0 DIR='' SOUL='' TEAM=main LAUNCH_CONFIG='' ONLY=''
while (($#)); do
  case $1 in
    --aweb) AWEB=${2-}; shift 2 ;;
    --a-home) A_HOME=${2-}; shift 2 ;;
    --b-home) B_HOME=${2-}; shift 2 ;;
    --a-name) A_NAME=${2-}; shift 2 ;;
    --b-name) B_NAME=${2-}; shift 2 ;;
    --with-lifecycle) LIFECYCLE=1; shift ;;
    --dir) DIR=${2-}; shift 2 ;;
    --soul) SOUL=${2-}; shift 2 ;;
    --team) TEAM=${2-}; shift 2 ;;
    --launch-config) LAUNCH_CONFIG=${2-}; shift 2 ;;
    --only) ONLY=${2-}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; refuse "unknown argument: $1" ;;
  esac
done

[[ -n $AWEB && -x $AWEB && ! -d $AWEB ]] || refuse "--aweb must name the aweb executable"
for pair in "a-home:$A_HOME" "b-home:$B_HOME"; do
  value=${pair#*:}
  [[ $value == /* && -d $value ]] || refuse "--${pair%%:*} must be an absolute path to an identity home"
done
[[ $A_HOME != "$B_HOME" ]] || refuse "--a-home and --b-home are one home"
for name in "$A_NAME" "$B_NAME"; do
  [[ $name != joan ]] || refuse "the script never sends to joan"
  [[ $name == scratch-* ]] || refuse "every name must start with scratch-, got '$name'"
  [[ $name =~ ^scratch-[a-z0-9-]+$ ]] || refuse "a name holds lowercase letters, digits and dashes only, got '$name'"
done
[[ $A_NAME != "$B_NAME" ]] || refuse "--a-name and --b-name are one name"
# QUIET_SOULS: the souls that --with-lifecycle may spawn. A soul is listed
# only by a reviewed change, when its own text (its AGENTS.md and the
# capabilities of its soul.yaml) was read and found to start no mail, thread,
# attention claim or agent by itself; the change says where it was checked.
# One soul today: scratch-quiet (universe/souls/scratch-quiet, a test soul made
# for this script; Joan's yes of 19 December 2026). Its text says: no mail, no
# thread, no agent, no command; `[no reply]` in a mail turn. Checked live on 19
# December 2026 with build 0.0.0-dev.46cf172c: one agent of it wrote `Quiet.` at
# its start, got one mail that asked for an answer, wrote `[no reply]`, and sent
# nothing. Every other soul that was read for it (19 December 2026) can write by
# itself at its start:
# - weasley and moody (hermione/souls), constellation-developer and
#   constellation-reviewer (constellation/souls): "If you were started with no
#   brief ... tell who started you to start the expert". moody also mails a
#   running lead when it has no parent.
# - voz-reviewer, calma-reviewer and pi-claudio-reviewer: at its start it
#   reviews a pull request and mails the team's expert when one runs.
# - voz-developer, calma-developer and pi-claudio-developer: no such line in
#   AGENTS.md, but the team rules (universe/capabilities/team-rules) and
#   oats.core, which every soul of reyero.io has, tell an agent that needs a
#   person to ask its person, and on the new aweb that is a mail ask.
QUIET_SOULS=(scratch-quiet)
if ((LIFECYCLE)); then
  [[ $DIR == /* && -d $DIR ]] || refuse "--with-lifecycle needs --dir, the organisation's folder, as an absolute path"
  [[ -n $SOUL ]] || refuse "--with-lifecycle needs --soul, the soul to spawn"
  ((${#QUIET_SOULS[@]} > 0)) || refuse "--with-lifecycle needs a soul that starts no mail by itself, and the list QUIET_SOULS of this script is empty (its comment says why)"
  quiet=0
  for name in "${QUIET_SOULS[@]}"; do [[ $SOUL == "$name" ]] && quiet=1; done
  ((quiet)) || refuse "--soul $SOUL is not on the list QUIET_SOULS of this script: ${QUIET_SOULS[*]}"
  [[ -n $TEAM ]] || refuse "--team is empty"
elif [[ -n $DIR || -n $SOUL || -n $LAUNCH_CONFIG ]]; then
  refuse "--dir, --soul and --launch-config are for --with-lifecycle"
fi
if [[ -n $ONLY ]]; then
  [[ $ONLY =~ ^([1-9]|1[0-2]|14|15)$ ]] || refuse "--only takes a scenario number, 1 to 12, 14 or 15"
  if ((ONLY >= 11 && ONLY <= 12 && !LIFECYCLE)); then refuse "scenarios 11 and 12 run only with --with-lifecycle"; fi
fi
command -v python3 >/dev/null || refuse "python3 is needed to read the client's JSON"
command -v timeout >/dev/null || refuse "timeout (coreutils) is needed"

# The caller's own seat is never used: every mail command names its home with
# --identity-home, and the lifecycle commands set the variable for A alone.
unset AWEB_STANDING_IDENTITY_HOME

WORK=$(mktemp -d "${TMPDIR:-/tmp}/thread-scenarios.XXXXXX") || refuse "cannot make a temporary folder"
chmod 700 "$WORK"

# --- Reading JSON --------------------------------------------------------------

cat >"$WORK/q.py" <<'PY'
"""Reads the aweb client's JSON answers for thread-scenarios.sh.

Each command prints one value. A value that the answer does not have prints
as an empty line; an answer that is no JSON prints <no JSON answer>, and a
thread that the page does not list prints <no such thread>.
"""
import hashlib
import json
import os
import re
import sys
import uuid

NO_JSON = "<no JSON answer>"
NO_THREAD = "<no such thread>"


class NoJSON(Exception):
    pass


def load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.loads(fh.read())
    except (OSError, ValueError) as exc:
        raise NoJSON() from exc


def dig(obj, path):
    if path in ("", "."):
        return obj
    for part in path.split("."):
        if isinstance(obj, list):
            try:
                obj = obj[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(obj, dict):
            obj = obj.get(part)
        else:
            return None
        if obj is None:
            return None
    return obj


def show(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True)
    return str(value)


def norm(text):
    return (text or "").replace("\r\n", "\n").strip()


def messages(doc):
    return doc.get("messages") or [] if isinstance(doc, dict) else []


def conversations(doc):
    return doc.get("conversations") or [] if isinstance(doc, dict) else []


def thread(doc, conv):
    for item in conversations(doc):
        if item.get("conversation_id") == conv:
            return item
    return None


def status_rows(doc):
    if isinstance(doc, dict) and isinstance(doc.get("result"), dict):
        doc = doc["result"]
    if not isinstance(doc, dict):
        return []
    rows = list(doc.get("instances") or [])
    for agent in doc.get("agents") or []:
        rows.extend(agent.get("instances") or [])
    return rows


def home_files(root):
    found = {}
    for top, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            if name.endswith(".lock"):
                continue
            path = os.path.join(top, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            with open(path, "rb") as fh:
                found[os.path.relpath(path, root)] = hashlib.sha256(fh.read()).hexdigest()
    return found


def main(cmd, args):
    if cmd == "get":  # get <file> <path>
        return show(dig(load(args[0]), args[1]))
    if cmd == "num":  # num <file> <path>: a number, 0 when absent
        value = dig(load(args[0]), args[1])
        return str(value if isinstance(value, int) and not isinstance(value, bool) else 0)
    if cmd == "msgcount":  # msgcount <file>
        return str(len(messages(load(args[0]))))
    if cmd == "body_count":  # body_count <file> <body>
        return str(sum(1 for m in messages(load(args[0])) if norm(m.get("body")) == norm(args[1])))
    if cmd == "body_field":  # body_field <file> <body> <field>: of the newest message with that body
        found = [m for m in messages(load(args[0])) if norm(m.get("body")) == norm(args[1])]
        return show(dig(found[-1], args[2])) if found else ""
    if cmd == "msg":  # msg <file> <message_id> <field>
        for m in messages(load(args[0])):
            if m.get("message_id") == args[1]:
                return show(dig(m, args[2]))
        return "<no such message>"
    if cmd == "question":  # question <file> <question message id> <field>
        for item in dig(load(args[0]), "thread.questions") or []:
            if item.get("message_id") == args[1]:
                return show(dig(item, args[2]))
        return "<no such question>"
    if cmd == "conv_count":  # conv_count <file> <conversation_id>: messages of that conversation
        return str(sum(1 for m in messages(load(args[0])) if m.get("conversation_id") == args[1]))
    if cmd == "thread":  # thread <file> <conversation_id> <path>
        item = thread(load(args[0]), args[1])
        return NO_THREAD if item is None else show(dig(item, args[2]))
    if cmd == "thread_num":  # thread_num <file> <conversation_id> <path>: 0 when absent
        item = thread(load(args[0]), args[1])
        if item is None:
            return NO_THREAD
        value = dig(item, args[2])
        return str(value if isinstance(value, int) and not isinstance(value, bool) else 0)
    if cmd == "has_thread":  # has_thread <file> <conversation_id>
        return "1" if thread(load(args[0]), args[1]) is not None else "0"
    if cmd == "title_count":  # title_count <file> <title>
        return str(sum(1 for c in conversations(load(args[0])) if norm(c.get("title")) == norm(args[1])))
    if cmd == "missing":  # missing <before> <after>: conversations of before that after lacks
        after = {c.get("conversation_id") for c in conversations(load(args[1]))}
        gone = [c.get("conversation_id") for c in conversations(load(args[0])) if c.get("conversation_id") not in after]
        return " ".join(sorted(x for x in gone if x))
    if cmd == "status":  # status <file> <instance> <field>
        for row in status_rows(load(args[0])):
            if row.get("instance") == args[1]:
                return show(dig(row, args[2]))
        return "<no such agent>"
    if cmd == "uuid":
        return str(uuid.uuid4())
    if cmd == "rand":
        return os.urandom(4).hex()
    if cmd == "set_url":  # set_url <home> <url>: every aweb_url of workspace.yaml and teams.yaml
        counts = []
        for name in ("workspace.yaml", "teams.yaml"):
            path = os.path.join(args[0], name)
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            text, n = re.subn(r"^(\s*(?:-\s+)?aweb_url:[ \t]*).*$", lambda m: m.group(1) + args[1], text, flags=re.M)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            counts.append(str(n))
        return " ".join(counts)
    if cmd == "hash_home":  # hash_home <home> <out>: writes the files' digests, prints their count
        found = home_files(args[0])
        with open(args[1], "w", encoding="utf-8") as fh:
            json.dump(found, fh, sort_keys=True)
        return str(len(found))
    if cmd == "changed":  # changed <before> <after>: names of files added, removed or changed
        before, after = load(args[0]), load(args[1])
        names = sorted(n for n in set(before) | set(after) if before.get(n) != after.get(n))
        return " ".join(names)
    raise SystemExit("q.py: unknown command " + cmd)


if __name__ == "__main__":
    try:
        print(main(sys.argv[1], sys.argv[2:]))
    except NoJSON:
        print(NO_JSON)
PY

q() { python3 -I "$WORK/q.py" "$@"; }

# --- Running the client --------------------------------------------------------

RC=0 OUT='' ERR=''
# run_as <identity home> <args...>: one command of the client, as that home.
run_as() {
  local home=$1
  shift
  timeout "$CMD_TIMEOUT" "$AWEB" --identity-home "$home" "$@" >"$WORK/out" 2>"$WORK/err" </dev/null
  RC=$?
  OUT=$(<"$WORK/out")
  ERR=$(<"$WORK/err")
  note_service_fault
}
as_a() { run_as "$A_HOME" "$@"; }
as_b() { run_as "$B_HOME" "$@"; }
as_who() {
  local who=$1
  shift
  case $who in
    A) as_a "$@" ;;
    B) as_b "$@" ;;
    *) run_as "$who" "$@" ;;
  esac
}

# run_lc <home for AWEB_STANDING_IDENTITY_HOME, or ""> <args...>: a lifecycle
# command of the framework (spawn, stop, start, status, retire) or refresh,
# from the organisation's folder. aweb refuses --identity-home before a
# framework verb, and `spawn --for-thread` sends its starting line from the
# home that AWEB_STANDING_IDENTITY_HOME names.
run_lc() {
  local home=$1
  shift
  if [[ -n $home ]]; then
    (cd "$DIR" && AWEB_STANDING_IDENTITY_HOME="$home" timeout "$LC_TIMEOUT" "$AWEB" "$@") >"$WORK/out" 2>"$WORK/err" </dev/null
  else
    (cd "$DIR" && timeout "$LC_TIMEOUT" "$AWEB" "$@") >"$WORK/out" 2>"$WORK/err" </dev/null
  fi
  RC=$?
  OUT=$(<"$WORK/out")
  ERR=$(<"$WORK/err")
  note_service_fault
}

# keep <name>: a copy of the last command's stdout, for later reads.
keep() {
  cp "$WORK/out" "$WORK/$1"
  printf '%s' "$WORK/$1"
}

# words: what the client said last (its error comes after any retry lines),
# on one line.
words() {
  local text
  text=$(printf '%s\n%s\n' "$ERR" "$OUT" | tr '\r\t' '  ' | grep -v '^ *$' | tail -n 2 | tr '\n' ' ' | sed 's/  */ /g; s/^ //; s/ $//')
  [[ -n $text ]] || text="(it said nothing; exit $RC)"
  printf '%.400s' "$text"
}

# SERVICE_FAULT: the client's words when a command of this scenario failed
# on an answer 5xx of the service (the client prints "http 5xx" in its
# error). It is no fault of the client: the client's JSON error then reads as
# an empty list or no value, which would make a FAIL that is not the
# client's. So the scenario's next check prints an ERROR line in its place,
# and its later checks do not run (service_gate).
SERVICE_FAULT='' STOPPED=0
note_service_fault() {
  ((RC != 0)) && [[ -z $SERVICE_FAULT ]] || return 0
  if printf '%s\n%s\n' "$ERR" "$OUT" | grep -qE '(^|[^0-9A-Za-z])http 5[0-9][0-9]([^0-9]|$)'; then
    SERVICE_FAULT=$(words)
  fi
}

is_uuid() { [[ $1 =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]]; }

body_file() {
  local f
  f=$(mktemp "$WORK/body.XXXXXX")
  printf '%s\n' "$1" >"$f"
  printf '%s' "$f"
}

# --- Checks ----------------------------------------------------------------------

SCN='' NCHK=0 TOTAL_PASS=0 TOTAL_FAIL=0 TOTAL_NEED=0 TOTAL_ERROR=0 TOTAL_COVERED=0
declare -a ORDER=() NEED_LIST=() COVERED_LIST=()
declare -A TITLE=() NPASS=() NFAIL=() NNEED=() NCOVERED=()

begin() {
  SCN=$1 NCHK=0 SERVICE_FAULT='' STOPPED=0
  ORDER+=("$1")
  TITLE[$1]=$2 NPASS[$1]=0 NFAIL[$1]=0 NNEED[$1]=0 NCOVERED[$1]=0
  printf '\n== %s. %s\n' "$1" "$2"
}

val() {
  local v=${1//$'\n'/ }
  [[ -n $v ]] || v="(none)"
  printf '%.200s' "$v"
}

# service_gate <what>: 0 when the check counts. After an answer 5xx of the
# service in this scenario, the first check prints an ERROR line with the
# service's words in its place, and every later check of it is not run.
service_gate() {
  [[ -n $SERVICE_FAULT ]] || return 0
  if ((!STOPPED)); then
    STOPPED=1 TOTAL_ERROR=$((TOTAL_ERROR + 1))
    printf 'ERROR %s %s: the service failed: %s (not the client; the later checks of this scenario did not run)\n' "$SCN" "$1" "$SERVICE_FAULT"
  fi
  return 1
}

pass() {
  service_gate "$1" || return 0
  NCHK=$((NCHK + 1)) TOTAL_PASS=$((TOTAL_PASS + 1))
  NPASS[$SCN]=$((NPASS[$SCN] + 1))
  printf 'PASS %s.%s %s\n' "$SCN" "$NCHK" "$1"
}

# fail <what> <why> [conversation id]
fail() {
  service_gate "$1" || return 0
  NCHK=$((NCHK + 1)) TOTAL_FAIL=$((TOTAL_FAIL + 1))
  NFAIL[$SCN]=$((NFAIL[$SCN] + 1))
  local line="FAIL $SCN.$NCHK $1: $2"
  [[ -z ${3-} ]] || line+=" (conversation $3)"
  printf '%s\n' "$line"
}

# needs_person <what> <why>: a check that only the person can make; not run.
needs_person() {
  NCHK=$((NCHK + 1)) TOTAL_NEED=$((TOTAL_NEED + 1))
  NNEED[$SCN]=$((NNEED[$SCN] + 1))
  NEED_LIST+=("$SCN.$NCHK $1")
  printf 'NEEDS-PERSON %s.%s %s: %s\n' "$SCN" "$NCHK" "$1" "$2"
}

# covered <what> <the repository's test that covers it>: a check that the
# script cannot make (an agent in a turn, a fault of the service between two
# mails of one command); not run.
covered() {
  NCHK=$((NCHK + 1)) TOTAL_COVERED=$((TOTAL_COVERED + 1))
  NCOVERED[$SCN]=$((NCOVERED[$SCN] + 1))
  COVERED_LIST+=("$SCN.$NCHK $1: $2")
  printf 'COVERED %s.%s %s: %s\n' "$SCN" "$NCHK" "$1" "$2"
}

# script_error <what> <why>: a step that only prepares the checks failed (a
# step of the script itself, or a command that sets a scenario up), not a
# check; the scenario stops there.
script_error() {
  TOTAL_ERROR=$((TOTAL_ERROR + 1))
  printf 'ERROR %s %s: %s (a step that prepares the checks, not a check; this scenario stops here)\n' "$SCN" "$1" "$2"
}

# eq <what> <expected> <got> [conversation id]
eq() {
  if [[ $3 == "$2" ]]; then pass "$1"; else fail "$1" "expected $(val "$2"), got $(val "$3")" "${4-}"; fi
}

# ok <what> <0|1> <why, when not> [conversation id]
ok() {
  if [[ $2 == 1 ]]; then pass "$1"; else fail "$1" "$3" "${4-}"; fi
}

# ran <what> [conversation id]: the last command exited 0.
ran() {
  if ((RC == 0)); then pass "$1"; else fail "$1" "exit $RC: $(words)" "${2-}"; fi
}

# refused <what> [conversation id]: the last command exited non-zero.
refused() {
  if ((RC != 0)); then pass "$1 (the client: $(words))"; else fail "$1" "expected a refusal, but it exited 0: $(words)" "${2-}"; fi
}

want() { [[ -z $ONLY || $ONLY == "$1" ]]; }

# --- What the run made ---------------------------------------------------------------

declare -a MADE=() SPAWNED=()
COPY=''
CLEANED=0

track() {
  local c
  for c in "${MADE[@]}"; do [[ $c == "$1" ]] && return 0; done
  MADE+=("$1")
}

# guard_to <name>: mail goes only to B and to an agent that this run spawned.
guard_to() {
  local s
  [[ $1 == "$B_NAME" ]] && return 0
  for s in "${SPAWNED[@]}"; do [[ $1 == "$s" ]] && return 0; done
  printf 'thread-scenarios: internal error: a mail to %s is not allowed\n' "$1" >&2
  exit 2
}

# conversation_of_last: the conversation that the last send names, also when
# it failed half way ("thread <id> exists ..."), or "".
conversation_of_last() {
  local c
  c=$(q get "$WORK/out" conversation_id)
  if ! is_uuid "$c"; then
    c=$(printf '%s %s' "$OUT" "$ERR" | grep -oE '(conversation_id=|thread )[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}' | head -n1 | grep -oE '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}')
  fi
  printf '%s' "$c"
}

# open_thread <to> <subject> <body> [more flags]: A opens a thread; CONV and MSG.
CONV='' MSG=''
open_thread() {
  local to=$1 subject=$2 text=$3 f
  shift 3
  guard_to "$to"
  f=$(body_file "$text")
  as_a mail send --to "$to" --subject "$subject" --body-file "$f" "$@" --json
  CONV=$(conversation_of_last)
  MSG=$(q get "$WORK/out" message_id)
  if [[ -n $CONV ]]; then track "$CONV"; fi
}

# send_in <conversation> <body> [more flags]: A sends into a thread; MSG.
send_in() {
  local f
  f=$(body_file "$2")
  as_a mail send --conversation-id "$1" --body-file "$f" "${@:3}" --json
  MSG=$(q get "$WORK/out" message_id)
}

# show_json <A|B|home> <conversation>: SHOW is the file of `mail show --json`.
SHOW=''
show_json() {
  as_who "$1" mail show --conversation-id "$2" --limit 500 --json
  SHOW=$(keep "show-$RANDOM.json")
}

# show_text <A|B> <conversation>: TEXT and VISIBLE, the count of messages that
# the text output shows.
TEXT='' VISIBLE=''
show_text() {
  as_who "$1" mail show --conversation-id "$2" --limit 500
  TEXT=$OUT
  if grep -q '^No messages\.' <<<"$TEXT"; then
    VISIBLE=0
  else
    VISIBLE=$(grep -oE '^Mail conversation [^ ]* \([0-9]+ messages\)' <<<"$TEXT" | grep -oE '[0-9]+ messages' | grep -oE '[0-9]+')
    [[ -n $VISIBLE ]] || VISIBLE="<no count: exit $RC: $(words)>"
  fi
}

# thread_page <A|B|home> <conversation>: TP is the page of `mail threads
# --state --json` that lists the conversation (or the last page read).
TP=''
thread_page() {
  local cursor='' page=0
  while ((page < 6)); do
    if [[ -n $cursor ]]; then
      as_who "$1" mail threads --state --limit 20 --cursor "$cursor" --json
    else
      as_who "$1" mail threads --state --limit 20 --json
    fi
    TP=$(keep "threads-$RANDOM.json")
    [[ $(q has_thread "$TP" "$2") == 1 ]] && return 0
    cursor=$(q get "$TP" next_cursor)
    [[ -n $cursor && $cursor != "<no JSON answer>" ]] || return 1
    page=$((page + 1))
  done
  return 1
}

# title_count <A|B> <title>: threads with that title, on the newest 100.
title_count() {
  as_who "$1" mail threads --limit 100 --json
  q title_count "$WORK/out" "$2"
}

unread_of_b() {
  thread_page B "$1"
  q thread_num "$TP" "$1" unread_count
}

inbox_count_b() {
  as_b mail inbox --count-only --json
  q num "$WORK/out" unread_count
}

parent_of() { # parent_of <A|B> <conversation>: from mail show --json
  show_json "$1" "$2"
  q get "$SHOW" thread.parent_conversation_id
}

# shellcheck disable=SC2034 # read by parent_thread through "PARENT_$1"
PARENT_1='' PARENT_2='' P=''
# parent_thread <1|2>: P is a plain thread of A and B, made once a run.
parent_thread() {
  local var="PARENT_$1"
  if [[ -z ${!var} ]]; then
    open_thread "$B_NAME" "scratch $RUN parent $1" "scratch-$RUN parent thread $1."
    if ((RC != 0)) || [[ -z $CONV ]]; then
      fail "open parent thread $1" "exit $RC: $(words)" "$CONV"
      P=''
      return 1
    fi
    printf -v "$var" '%s' "$CONV"
  fi
  P=${!var}
}

# --- Cleanup -------------------------------------------------------------------------

cleanup() {
  ((CLEANED)) && return 0
  CLEANED=1
  local c s qid
  if [[ -n $COPY ]]; then rm -rf "$COPY"; fi
  for c in "${MADE[@]}"; do
    as_a mail resolve "$c" --json
    if ((RC != 0)) && grep -q 'question_open' <<<"$OUT $ERR"; then
      show_json A "$c"
      qid=$(q get "$SHOW" thread.questions.-1.message_id)
      if [[ -n $qid ]]; then as_a mail withdraw "$qid" --json; fi
      as_a mail resolve "$c" --json
    fi
    if [[ $SCN == end ]]; then
      if ((RC == 0)); then pass "resolve thread $c"; else fail "resolve thread" "exit $RC: $(words)" "$c"; fi
    elif ((RC != 0)); then
      printf 'WARN could not resolve %s: %s\n' "$c" "$(words)" >&2
    fi
  done
  for s in "${SPAWNED[@]}"; do
    run_lc "" status --json --dir "$DIR"
    [[ $(q status "$WORK/out" "$s" instance) == "$s" ]] || continue
    run_lc "" retire "$s" --dir "$DIR" --json
    if [[ $SCN == end ]]; then
      if ((RC == 0)); then pass "retire $s"; else fail "retire $s" "exit $RC: $(words); retire it by hand: aweb retire $s --dir $DIR"; fi
    elif ((RC != 0)); then
      printf 'WARN could not retire %s: %s; retire it by hand: aweb retire %s --dir %s\n' "$s" "$(words)" "$s" "$DIR" >&2
    fi
  done
}

# shellcheck disable=SC2329 # the EXIT trap runs it
on_exit() {
  local code=$?
  cleanup
  rm -rf "$WORK"
  exit "$code"
}
trap on_exit EXIT
trap 'exit 130' INT TERM

# --- Before the first mail ---------------------------------------------------------------

RUN=$(q rand)
printf 'thread-scenarios: run %s, A=%s, B=%s\n' "$RUN" "$A_NAME" "$B_NAME"
printf 'temporary folder: %s (it holds a copy of A'"'"'s home in scenario 10; the exit trap deletes it)\n' "$WORK"
printf 'client: %s (%s)\n' "$AWEB" "$("$AWEB" version 2>&1 | head -n1)"

for who in A B; do
  if [[ $who == A ]]; then name=$A_NAME; else name=$B_NAME; fi
  as_who "$who" workspace status --json
  alias=$(q get "$WORK/out" workspace.alias)
  [[ $alias == "$name" ]] || refuse "the home of $who is not $name: workspace status names '$alias' ($(words))"
done
as_a who --json
A_ID=$(q get "$WORK/out" id)
A_PERSON=$(q get "$WORK/out" human_id)
as_b who --json
B_ID=$(q get "$WORK/out" id)
[[ -n $A_ID && -n $B_ID && $A_ID != "<no JSON answer>" && $B_ID != "<no JSON answer>" ]] || refuse "aweb who does not name A or B: $(words)"

if ((LIFECYCLE)); then
  run_lc "" status --json --dir "$DIR"
  for name in "$A_NAME" "$B_NAME"; do
    if [[ $(q status "$WORK/out" "$name" running) == true ]]; then
      refuse "$name runs a session: its wakes would read and answer the run's mail; stop it first (aweb stop $name --dir $DIR)"
    fi
  done
fi

# `mail ask` has no --to: it asks only the person the home answers to (aweb
# who's human_id). The ask checks run only when that person is B; else each
# is a FAIL in the client's own words, and nothing goes to that person.
ASK_WORDS=$("$AWEB" mail ask --help 2>&1 | head -n1)
CAN_ASK=0
if [[ -n $A_PERSON && $A_PERSON == "$B_ID" ]]; then CAN_ASK=1; fi
ASK_BLOCKED="not run: mail ask has no --to and asks only the person A answers to ($(val "$A_PERSON")), who is not B ($B_ID); the client says: \"$ASK_WORDS\"; nothing was sent"
# ask_needs <what> <the repository's test that covers it>
ask_needs() { needs_person "$1" "$ASK_BLOCKED; covered by $2"; }
# A line is hidden only in a thread that a person is in, and the script
# sends nothing to a person.
PARENT_HIDDEN="not run: a line is hidden only in a thread that a person is in, and the script sends nothing to a person; covered by TestLinesAreNotMessages (mail_lines_test.go), every line with the parent line, and TestAgentThreadParentSendAndAsk (mail_question_test.go), the person's unread count after mail send --parent"
# A parent counts only from the thread's own agent, in a verified mail, in a
# thread with its person (upstream's rule, merged from awebai one-organisation
# at a8c98db9). Between two agents a parent line is a message and gives no
# parent, so every read of a parent that the script could check is the
# person's.
PARENT_PERSON="not run: a parent counts only from the thread's own agent in a thread with its person, and between two agents a parent line gives no parent; the script sends nothing to a person; covered by TestMailParentIsFirstAndOnlyVerifiedAgentLinesProject (mail_parent_test.go), the parent from the agent's and the person's side, --newest, --parent none, a loop and a parent that the reader cannot read, TestAgentThreadParentSendAndAsk (mail_question_test.go), a re-parent, and TestAnotherAgentsParentLineSetsNothing (mail_parent_sender_test.go)"
# parent_between <who> <read> <what the agent gave> <what> <conversation>: a
# parent read between A and B. Between two agents a parent line gives no
# parent, so each side reads none. When B is A's person (CAN_ASK), the thread
# is A's with its person: A reads the parent that it gave, and B, which reads
# with an agent's home, reads none.
parent_between() {
  local want=''
  if ((CAN_ASK)) && [[ $1 == A ]]; then want=$3; fi
  eq "$4" "$want" "$2" "$5"
}

body() { printf 'scratch test mail of thread-scenarios.sh, run %s: %s' "$RUN" "$1"; }

# --- 1. Open a thread ------------------------------------------------------------------------

scenario_1() {
  begin 1 "Open a thread"
  local s="scratch $RUN 1 open a thread" text c who
  text=$(body "1, the first message")
  open_thread "$B_NAME" "$s" "$text"
  c=$CONV
  ran "mail send --to --subject opens a thread" "$c"
  is_uuid "$c" || { ((RC != 0)) || fail "the answer names the new conversation" "$(words)" "$c"; return; }
  for who in A B; do
    show_json "$who" "$c"
    eq "messages from $who's side" 1 "$(q msgcount "$SHOW")" "$c"
    eq "the message from $who's side" "$text" "$(q get "$SHOW" messages.0.body)" "$c"
    eq "the subject from $who's side" "$s" "$(q get "$SHOW" messages.0.subject)" "$c"
    eq "threads with this title from $who's side" 1 "$(title_count "$who" "$s")" "$c"
    thread_page "$who" "$c"
    eq "the title in $who's threads" "$s" "$(q thread "$TP" "$c" title)" "$c"
  done
  eq "unread of B in the thread" 1 "$(unread_of_b "$c")" "$c"
  as_b mail inbox --json
  eq "the message in B's inbox --json" 1 "$(q conv_count "$WORK/out" "$c")" "$c"
}

# --- 2. Open a child thread -------------------------------------------------------------------

scenario_2() {
  begin 2 "Open a child thread (--parent)"
  parent_thread 1 || return
  local p=$P s="scratch $RUN 2 child" text c who before after
  text=$(body "2, the child's message")
  before=$(inbox_count_b)
  open_thread "$B_NAME" "$s" "$text" --parent "$p"
  c=$CONV
  ran "mail send --to --subject --parent opens a child" "$c"
  is_uuid "$c" || { ((RC != 0)) || fail "the answer names the new conversation" "$(words)" "$c"; return; }
  for who in A B; do
    show_json "$who" "$c"
    eq "the first mail is the parent line, from $who's side" "parent: $p" "$(q get "$SHOW" messages.0.body)" "$c"
    parent_between "$who" "$(q get "$SHOW" thread.parent_conversation_id)" "$p" "parent_conversation_id from $who's side: none between two agents" "$c"
    eq "the message is the second mail, from $who's side" "$text" "$(q get "$SHOW" messages.1.body)" "$c"
    eq "mails in --json from $who's side" 2 "$(q msgcount "$SHOW")" "$c"
  done
  for who in A B; do
    thread_page "$who" "$c"
    parent_between "$who" "$(q thread "$TP" "$c" thread.parent_conversation_id)" "$p" "parent_conversation_id in $who's threads --state: none between two agents" "$c"
  done
  needs_person "parent_conversation_id of the child in mail show --json and threads --state --json, from the agent's and the person's side" "$PARENT_PERSON"
  # Between two agents the parent line is a message, as every line is
  # (scenario 8): shown and counted.
  eq "unread of B in the thread: the parent line and the message" 2 "$(unread_of_b "$c")" "$c"
  after=$(inbox_count_b)
  eq "B's inbox --count-only grows by two" 2 "$((after - before))" "$c"
  show_text B "$c"
  eq "messages in B's text output: the parent line and the message" 2 "$VISIBLE" "$c"
  ok "between two agents the parent line is a message in B's text output" "$(grep -qF "parent: $p" <<<"$TEXT" && echo 1 || echo 0)" "the text leaves out 'parent: $p'" "$c"
  as_b mail inbox
  ok "B's inbox text shows the message" "$(grep -qF "$text" <<<"$OUT" && echo 1 || echo 0)" "the message is not in the text: $(words)" "$c"
  ok "between two agents B's inbox text shows the parent line" "$(grep -qF "parent: $p" <<<"$OUT" && echo 1 || echo 0)" "the inbox text leaves out 'parent: $p'" "$c"
  needs_person "the parent line is no message and no unread in a thread with the person" "$PARENT_HIDDEN"
}

# --- 3. A thread opened with a question -------------------------------------------------------

scenario_3() {
  begin 3 "A thread opened with mail ask --subject --parent"
  if ((!CAN_ASK)); then
    ask_needs "the first mail of mail ask --subject --parent is the parent line" "TestMailParentIsFirstAndOnlyVerifiedAgentLinesProject (mail_parent_test.go), both sides"
    ask_needs "parent_conversation_id of the question's thread, from both sides" "TestMailParentIsFirstAndOnlyVerifiedAgentLinesProject (mail_parent_test.go), both sides; TestAgentThreadParentSendAndAsk, the asker's side; TestPersonReadsAThreadAskedWithAParent, the person's side"
    ask_needs "the question is open, from both sides" "TestAgentThreadParentSendAndAsk, the asker's side; TestPersonReadsAThreadAskedWithAParent, the person's side; TestAgentAsksItsPerson, both sides, with no parent"
    ask_needs "unread of the person is 1, not 2" "TestPersonReadsAThreadAskedWithAParent; TestAgentThreadParentSendAndAsk covers it for mail send"
    return
  fi
  parent_thread 1 || return
  local p=$P s="scratch $RUN 3 question" f c qid who
  f=$(body_file "$(body "3, a question")")
  as_a mail ask --subject "$s" --parent "$p" --choice Yes --choice No --body-file "$f" --json
  c=$(conversation_of_last)
  qid=$(q get "$WORK/out" message_id)
  if [[ -n $c ]]; then track "$c"; fi
  ran "mail ask --subject --parent opens a thread" "$c"
  is_uuid "$c" || { ((RC != 0)) || fail "the answer names the new conversation" "$(words)" "$c"; return; }
  for who in A B; do
    show_json "$who" "$c"
    eq "the first mail is the parent line, from $who's side" "parent: $p" "$(q get "$SHOW" messages.0.body)" "$c"
    parent_between "$who" "$(q get "$SHOW" thread.parent_conversation_id)" "$p" "parent_conversation_id from $who's side" "$c"
    eq "the question is open, from $who's side" "open" "$(q get "$SHOW" thread.questions.-1.state)" "$c"
    eq "the open question is the one asked, from $who's side" "$qid" "$(q get "$SHOW" thread.questions.-1.message_id)" "$c"
    thread_page "$who" "$c"
    parent_between "$who" "$(q thread "$TP" "$c" thread.parent_conversation_id)" "$p" "parent_conversation_id in $who's threads --state" "$c"
  done
  needs_person "parent_conversation_id of the question's thread, read by the person in their own session" "$PARENT_PERSON"
  eq "unread of B in the thread" 1 "$(unread_of_b "$c")" "$c"
}

# --- 4. Re-parent -------------------------------------------------------------------------------

scenario_4() {
  begin 4 "Re-parent a thread, and --parent none"
  parent_thread 1 || return
  local p1=$P p2 c want who
  parent_thread 2 || return
  p2=$P
  open_thread "$B_NAME" "scratch $RUN 4 re-parent" "$(body "4, a thread that gets parents")"
  c=$CONV
  ran "open the thread" "$c"
  is_uuid "$c" || return
  local label lines=0
  for label in "parent 1" "parent 2" none; do
    case $label in
      "parent 1") want=$p1 ;;
      "parent 2") want=$p2 ;;
      none) want=none ;;
    esac
    as_a mail send --conversation-id "$c" --parent "$want" --json
    ran "mail send --conversation-id --parent <$label>" "$c"
    for who in A B; do
      local expect=$want
      [[ $want != none ]] || expect=""
      parent_between "$who" "$(parent_of "$who" "$c")" "$expect" "the parent after --parent <$label>, from $who's side: none between two agents" "$c"
      thread_page "$who" "$c"
      parent_between "$who" "$(q thread "$TP" "$c" thread.parent_conversation_id)" "$expect" "the parent after --parent <$label>, in $who's threads --state: none between two agents" "$c"
    done
    # Between two agents each parent line is a message, and B reads none.
    lines=$((lines + 1))
    eq "unread of B after --parent <$label>: the message and $lines parent lines" $((1 + lines)) "$(unread_of_b "$c")" "$c"
  done
  needs_person "the parent lines are no unread in a thread with the person" "$PARENT_HIDDEN"
  needs_person "the parent after a re-parent and after --parent none, from the agent's and the person's side" "$PARENT_PERSON"
  for who in A B; do
    show_json "$who" "$c"
    eq "mails in --json from $who's side (the message and three parent lines)" 4 "$(q msgcount "$SHOW")" "$c"
  done
}

# --- 5. Parents that cannot be ------------------------------------------------------------------

scenario_5() {
  begin 5 "A parent that is the thread itself, a loop, one that A cannot read"
  local self x y none n0 n1 who RC_SEND
  open_thread "$B_NAME" "scratch $RUN 5 own parent" "$(body "5, a thread made its own parent")"
  self=$CONV
  ran "open the thread" "$self"
  if is_uuid "$self"; then
    as_a mail send --conversation-id "$self" --parent "$self" --json
    RC_SEND=$RC
    local said
    if ((RC != 0)); then said="refused: $(words)"; else said="sent, exit 0"; fi
    for who in A B; do
      local got
      got=$(parent_of "$who" "$self")
      if ((RC_SEND != 0)) || [[ $got != "$self" ]]; then
        pass "the thread as its own parent, from $who's side: no such parent (the client: $said; parent read: $(val "$got"))"
      else
        fail "the thread as its own parent, from $who's side" "the client sent the line and reads the thread as its own parent" "$self"
      fi
    done
  fi

  open_thread "$B_NAME" "scratch $RUN 5 loop x" "$(body "5, loop thread x")"
  x=$CONV
  open_thread "$B_NAME" "scratch $RUN 5 loop y" "$(body "5, loop thread y")"
  y=$CONV
  if is_uuid "$x" && is_uuid "$y"; then
    as_a mail send --conversation-id "$x" --parent "$y" --json
    ran "x gets the parent y" "$x"
    as_a mail send --conversation-id "$y" --parent "$x" --json
    RC_SEND=$RC
    local said
    if ((RC != 0)); then said="refused: $(words)"; else said="sent, exit 0"; fi
    for who in A B; do
      local px py
      px=$(parent_of "$who" "$x")
      py=$(parent_of "$who" "$y")
      # Between two agents no parent is read, so the client sees no chain
      # and sends the line: the refusal parent_loop needs a thread with the
      # person (below).
      if ((RC_SEND != 0)) || ! [[ $px == "$y" && $py == "$x" ]]; then
        pass "y gets the parent x (a loop), from $who's side: no loop is read (the client: $said; x's parent: $(val "$px"), y's: $(val "$py"))"
      else
        fail "y gets the parent x (a loop), from $who's side" "the client sent the line and reads a loop: x's parent is y, y's parent is x" "$y"
      fi
    done
  else
    fail "open the two threads of the loop" "exit $RC: $(words)"
  fi
  needs_person "--parent that would close a loop is refused (parent_loop)" "not run: the client reads a chain of parents only in a thread with the person, and the script sends nothing to a person; covered by TestMailParentIsFirstAndOnlyVerifiedAgentLinesProject (mail_parent_test.go) and TestParentIsCheckedBeforeItIsSent (mail_lines_test.go)"

  open_thread "$B_NAME" "scratch $RUN 5 no conversation" "$(body "5, a parent that A cannot read")"
  none=$CONV
  if is_uuid "$none"; then
    # A parent that A cannot read is sent: the service answers 404 also for
    # another agent's thread with the person, the usual parent of a lead's
    # thread, so the client cannot tell it from no conversation. A reader
    # that cannot read it either keeps it; the app drops a parent that is no
    # thread of the person.
    local ghost
    ghost=$(q uuid)
    as_a mail send --conversation-id "$none" --parent "$ghost" --json
    ran "a parent that A cannot read is sent" "$none"
    for who in A B; do
      parent_between "$who" "$(parent_of "$who" "$none")" "$ghost" "a parent that A cannot read, from $who's side: none between two agents" "$none"
    done
    needs_person "a parent that A cannot read is read as sent, from the agent's and the person's side" "not run: a parent counts only in a thread with the person, and the script sends nothing to a person; covered by TestMailParentIsFirstAndOnlyVerifiedAgentLinesProject (mail_parent_test.go), another agent's thread as the parent, and TestChildUnderAnotherAgentsThread (mail_lines_test.go)"
    show_json A "$none"
    n0=$(q msgcount "$SHOW")
    as_a mail send --conversation-id "$none" --parent NOT-A-CONVERSATION --json
    refused "a parent that is not a conversation ID" "$none"
    show_json A "$none"
    n1=$(q msgcount "$SHOW")
    eq "nothing sent for a parent that is not a conversation ID" "$n0" "$n1" "$none"
  else
    fail "open the thread" "exit $RC: $(words)"
  fi
}

# --- 6. A question and its answers --------------------------------------------------------------

question_state() { # question_state <who> <conversation> <question id> <field>
  show_json "$1" "$2"
  q question "$SHOW" "$3" "$4"
}

ask_in() { # ask_in <conversation>: A asks; QID
  local f
  f=$(body_file "$(body "a question")")
  as_a mail ask --conversation-id "$1" --choice Yes --choice No --body-file "$f" --json
  QID=$(q get "$WORK/out" message_id)
}

scenario_6() {
  begin 6 "A question: answers by a choice and in words, a second question, withdraw"
  if ((!CAN_ASK)); then
    ask_needs "a question is open, from both sides" "TestAgentAsksItsPerson"
    ask_needs "a second question while one is open is refused" "TestAgentAsksItsPerson"
    ask_needs "the answer by a choice, from both sides" "TestAgentAsksItsPerson"
    ask_needs "the answer in words: the person's next mail closes the question" "TestPersonAnswersInWords"
    ask_needs "withdraw a question, from both sides" "TestAgentAsksItsPerson"
    return
  fi
  local c who n0 n1 rid QID
  open_thread "$B_NAME" "scratch $RUN 6 questions" "$(body "6, a thread for questions")"
  c=$CONV
  ran "open the thread" "$c"
  is_uuid "$c" || return

  ask_in "$c"
  ran "mail ask --conversation-id" "$c"
  local q1=$QID
  for who in A B; do eq "the question is open, from $who's side" open "$(question_state "$who" "$c" "$q1" state)" "$c"; done
  show_json A "$c"
  n0=$(q msgcount "$SHOW")
  ask_in "$c"
  refused "a second question while one is open" "$c"
  show_json A "$c"
  n1=$(q msgcount "$SHOW")
  eq "nothing sent for the second question" "$n0" "$n1" "$c"

  as_b mail answer "$q1" 1 --json
  ran "B answers by choice 1" "$c"
  for who in A B; do
    eq "the question is answered, from $who's side" answered "$(question_state "$who" "$c" "$q1" state)" "$c"
    eq "the choice, from $who's side" 1 "$(question_state "$who" "$c" "$q1" choice)" "$c"
  done

  ask_in "$c"
  local q2=$QID
  ran "A asks again" "$c"
  local f
  f=$(body_file "$(body "6, an answer in words")")
  as_b mail reply "$q2" --body-file "$f" --json
  rid=$(q get "$WORK/out" message_id)
  ran "B answers in words (mail reply)" "$c"
  for who in A B; do
    eq "the question is answered, from $who's side" answered "$(question_state "$who" "$c" "$q2" state)" "$c"
    eq "no choice for an answer in words, from $who's side" "" "$(question_state "$who" "$c" "$q2" choice)" "$c"
    eq "the words close it, from $who's side" "$rid" "$(question_state "$who" "$c" "$q2" closed_by)" "$c"
  done

  ask_in "$c"
  local q3=$QID
  ran "A asks a third time" "$c"
  as_a mail withdraw "$q3" --json
  ran "A withdraws it" "$c"
  for who in A B; do eq "the question is withdrawn, from $who's side" withdrawn "$(question_state "$who" "$c" "$q3" state)" "$c"; done
}

# --- 7. Resolve and reopen -----------------------------------------------------------------------

resolved_of() { # resolved_of <who> <conversation>
  show_json "$1" "$2"
  local r
  r=$(q get "$SHOW" thread.resolved)
  printf '%s' "${r:-false}"
}

scenario_7() {
  begin 7 "Resolve, reopen, resolve by the other side"
  local c who QID by_a by_b
  open_thread "$B_NAME" "scratch $RUN 7 resolve" "$(body "7, a thread to resolve")"
  c=$CONV
  ran "open the thread" "$c"
  is_uuid "$c" || return
  if ((CAN_ASK)); then
    ask_in "$c"
    local q1=$QID
    as_a mail resolve "$c" --json
    refused "resolve with an open question" "$c"
    for who in A B; do eq "not resolved, from $who's side" false "$(resolved_of "$who" "$c")" "$c"; done
    as_a mail withdraw "$q1" --json
    ran "A withdraws the question" "$c"
  else
    ask_needs "resolve with an open question is refused" "TestAgentAsksItsPerson"
  fi
  as_a mail resolve "$c" --json
  ran "A resolves" "$c"
  for who in A B; do
    eq "resolved, from $who's side" true "$(resolved_of "$who" "$c")" "$c"
    thread_page "$who" "$c"
    eq "resolved in $who's threads --state" true "$(q thread "$TP" "$c" thread.resolved)" "$c"
  done
  as_a mail reopen "$c" --json
  ran "A reopens" "$c"
  for who in A B; do eq "open again, from $who's side" false "$(resolved_of "$who" "$c")" "$c"; done
  as_b mail resolve "$c" --json
  ran "B resolves (the other side)" "$c"
  for who in A B; do eq "resolved by B, from $who's side" true "$(resolved_of "$who" "$c")" "$c"; done
  show_json A "$c"
  by_a=$(q get "$SHOW" thread.resolved_by)
  show_json B "$c"
  by_b=$(q get "$SHOW" thread.resolved_by)
  ok "both sides name one resolving mail" "$([[ -n $by_a && $by_a == "$by_b" ]] && echo 1 || echo 0)" "A reads $(val "$by_a"), B reads $(val "$by_b")" "$c"
}

# --- 8. The quiet lines ----------------------------------------------------------------------------

# A line is no message only in a thread that a person is in. A and B are two
# agents, so here each line is a message: it shows, it counts, and --json
# keeps it. That a line is hidden in a thread with the person is a check that
# only the person can make.
scenario_8() {
  begin 8 "Thinking, points, state and title lines between two agents are messages"
  local c unread count kind line first who
  open_thread "$B_NAME" "scratch $RUN 8 quiet lines" "$(body "8, the one message of this thread")"
  c=$CONV
  ran "open the thread" "$c"
  is_uuid "$c" || return
  unread=$(unread_of_b "$c")
  eq "unread of B before the lines" 1 "$unread" "$c"
  for kind in thinking points state title; do
    case $kind in
      thinking) line="thinking: scratch $RUN checks the quiet lines" ;;
      points) line="points: scratch $RUN one point is open"$'\n''<items boxes>'$'\n''  <item>scratch point</item>'$'\n''</items>' ;;
      state) line="state: waiting scratch $RUN waits for a scratch Task"$'\n''on: task:scratch-wait' ;;
      title) line="title: scratch $RUN quiet lines, renamed" ;;
    esac
    first=${line%%$'\n'*}
    count=$(inbox_count_b)
    send_in "$c" "$line"
    ran "A sends a $kind line" "$c"
    unread=$((unread + 1)) count=$((count + 1))
    for who in A B; do
      show_text "$who" "$c"
      ok "between two agents the $kind line is a message in $who's text output" "$(grep -qF "$first" <<<"$TEXT" && echo 1 || echo 0)" "the text leaves it out ($VISIBLE messages shown)" "$c"
    done
    eq "unread of B after the $kind line" "$unread" "$(unread_of_b "$c")" "$c"
    eq "B's inbox --count-only after the $kind line" "$count" "$(inbox_count_b)" "$c"
    show_json B "$c"
    eq "the $kind line is in messages of B's --json" 1 "$(q body_count "$SHOW" "$line")" "$c"
  done
  needs_person "the lines are no message, no unread and never the last line in a thread with the person" "not run: a line is hidden only in a thread that a person is in, and the script sends nothing to a person; covered by TestLinesAreNotMessages (mail_lines_test.go)"
}

# --- 9. A parent line by hand ------------------------------------------------------------------------

# Only --parent sends a parent line: a mail whose first line is a parent line
# is refused before anything is sent (parent_line_by_hand), so this client
# cannot open a thread with only its parent line. An opening that stops after
# its parent line is a fault of the service between the two mails of one
# command, which the script cannot make: a repository test covers it.
scenario_9() {
  begin 9 "A parent line by hand is refused; an opening that stops half way"
  parent_thread 1 || return
  local p=$P s="scratch $RUN 9 parent by hand" who
  open_thread "$B_NAME" "$s" "parent: $p"
  refused "a mail whose first line is a parent line, at the open of a thread" "$CONV"
  ok "the refusal is parent_line_by_hand" "$(grep -qF parent_line_by_hand <<<"$OUT $ERR" && echo 1 || echo 0)" "the client: $(words)" "$CONV"
  for who in A B; do
    eq "threads with this title, from $who's side: none, nothing was sent" 0 "$(title_count "$who" "$s")"
  done
  covered "an opening that stops after its parent line names the thread and what was not sent, and says to send the rest with mail send --conversation-id, never to open the thread again" "TestOpeningMailSendParentFirstAndFailureRecovery (mail_parent_lines_test.go) and TestSendMailWithLinesFailure (mail_hand_lines_test.go)"
}

# --- 10. The service cannot be reached ----------------------------------------------------------------

scenario_10() {
  begin 10 "A read and a send when the service cannot be reached"
  local s="scratch $RUN 10 unreachable" url="http://127.0.0.1:9" nset changed f two_counts='^[1-9][0-9]* [1-9][0-9]*$'
  COPY=$(mktemp -d "$WORK/copy.XXXXXX")
  chmod 700 "$COPY"
  if ! cp -a "$A_HOME" "$COPY/home" 2>/dev/null; then
    script_error "copy A's home" "the copy failed"
    rm -rf "$COPY"
    COPY=''
    return
  fi
  nset=$(q set_url "$COPY/home" "$url" 2>&1)
  if ! [[ $nset =~ $two_counts ]]; then
    # Without the edit, the send below would reach the real service.
    script_error "set aweb_url of the copy to $url" "lines changed in workspace.yaml and teams.yaml: $(val "$nset")"
    rm -rf "$COPY"
    COPY=''
    return
  fi
  q hash_home "$COPY/home" "$WORK/hash-before.json" >/dev/null

  run_as "$COPY/home" mail threads --json
  ok "a read fails (non-zero exit)" "$( ((RC != 0)) && echo 1 || echo 0)" "it exited 0: $(words)"
  ok "the read's error names the service (the client: $(words))" "$(grep -qF "127.0.0.1:9" <<<"$OUT $ERR" && echo 1 || echo 0)" "the client: $(words)"

  guard_to "$B_NAME"
  f=$(body_file "$(body "10, a mail that must not arrive")")
  run_as "$COPY/home" mail send --to "$B_NAME" --subject "$s" --body-file "$f" --json
  ok "a send fails (non-zero exit)" "$( ((RC != 0)) && echo 1 || echo 0)" "it exited 0: $(words)"
  ok "the send's error names the service (the client: $(words))" "$(grep -qF "127.0.0.1:9" <<<"$OUT $ERR" && echo 1 || echo 0)" "the client: $(words)"
  eq "nothing arrived at B" 0 "$(title_count B "$s")"

  q hash_home "$COPY/home" "$WORK/hash-after.json" >/dev/null
  changed=$(q changed "$WORK/hash-before.json" "$WORK/hash-after.json")
  ok "the client wrote nothing in the copied home" "$([[ -z $changed ]] && echo 1 || echo 0)" "files changed: $changed"
  rm -rf "$COPY"
  if [[ -e $COPY ]]; then script_error "delete the copy of A's home" "$COPY is still there; delete it by hand"; fi
  COPY=''
}

# --- 11 and 12. An agent's lifecycle ---------------------------------------------------------------

SPAWN_NAME='' SPAWN_HOME=''

# new_spawn_name: SPAWN_NAME is scratch-<random>, a name that no agent of
# --dir has now. So whatever has that name after the spawn is this run's, and
# cleanup may retire it.
new_spawn_name() {
  local _
  for _ in 1 2 3 4 5; do
    SPAWN_NAME="scratch-$(q rand)"
    run_lc "" status --json --dir "$DIR"
    if ((RC != 0)); then
      script_error "list the agents before a spawn" "exit $RC: $(words)"
      SPAWN_NAME=''
      return 1
    fi
    [[ $(q status "$WORK/out" "$SPAWN_NAME" instance) == "$SPAWN_NAME" ]] || return 0
  done
  script_error "find a free scratch name" "five random names were all in use"
  SPAWN_NAME=''
  return 1
}

scratch_task() {
  body_file "You are a scratch agent of a test run of scripts/thread-scenarios.sh (run $RUN). Do nothing: open no thread, send no mail, start no agent, change no file. When a mail comes, write exactly [no reply] and nothing else."
}

spawn_flags() {
  printf '%s\n' "$SOUL" --team "$TEAM" --dir "$DIR"
  if [[ -n $LAUNCH_CONFIG ]]; then printf '%s\n' --launch-config "$LAUNCH_CONFIG"; fi
}

agent_field() { # agent_field <name> <field>
  run_lc "" status --json --dir "$DIR"
  q status "$WORK/out" "$1" "$2"
}

wait_running() { # wait_running <name> <true|false> <seconds>
  local deadline=$((SECONDS + $3)) got
  while :; do
    got=$(agent_field "$1" running)
    [[ $got == "$2" ]] && { printf '%s' "$got"; return 0; }
    ((SECONDS >= deadline)) && { printf '%s' "$got"; return 1; }
    sleep 5
  done
}

wait_read() { # wait_read <conversation> <message id> <seconds>: read_at, or ""
  local deadline=$((SECONDS + $3)) got
  while :; do
    show_json A "$1"
    got=$(q msg "$SHOW" "$2" read_at)
    [[ -n $got && $got != "<no such message>" && $got != "<no JSON answer>" ]] && { printf '%s' "$got"; return 0; }
    ((SECONDS >= deadline)) && { printf '%s' "$got"; return 1; }
    sleep 10
  done
}

scenario_11() {
  begin 11 "spawn --for-thread --thread-title"
  parent_thread 1 || return
  local p=$P t="scratch $RUN spawned agent" tf n0 n1 line home
  local -a flags
  mapfile -t flags < <(spawn_flags)
  new_spawn_name || return
  tf=$(scratch_task)
  run_lc "$A_HOME" spawn "${flags[@]}" --name "$SPAWN_NAME" --task-file "$tf" --for-thread "$p" --thread-title "$t" --json
  SPAWNED+=("$SPAWN_NAME")
  ran "aweb spawn $SOUL --for-thread --thread-title" "$p"
  if ((RC != 0)); then SPAWN_NAME=''; return; fi # 12 spawns its own; cleanup still looks for this one
  local answer
  answer=$(keep spawn.json)
  eq "the spawn says the starting line was sent" true "$(q get "$answer" starting_sent)" "$p"
  home=$(q get "$answer" spawn.home)
  [[ $home == /* ]] || home=$(agent_field "$SPAWN_NAME" home)
  SPAWN_HOME=$home
  if [[ $home == /* && -f $home/TASK.md ]]; then
    ok "the new agent's task holds the parent" "$(grep -qF "$p" "$home/TASK.md" && echo 1 || echo 0)" "TASK.md does not name $p" "$p"
    ok "the new agent's task holds the title" "$(grep -qF "$t" "$home/TASK.md" && echo 1 || echo 0)" "TASK.md does not hold the title '$t'" "$p"
  else
    fail "the new agent's task" "no TASK.md in its home ($(val "$home"))" "$p"
  fi
  line="starting: $SPAWN_NAME | $t"
  for who in A B; do
    show_json "$who" "$p"
    eq "the starting line in the parent thread, from $who's side" 1 "$(q body_count "$SHOW" "$line")" "$p"
  done
  eq "the starting line comes from A" "$A_NAME" "$(q body_field "$SHOW" "$line" from_alias)" "$p"

  show_json A "$p"
  n0=$(q msgcount "$SHOW")
  tf=$(scratch_task)
  run_lc "$A_HOME" spawn "${flags[@]}" --name "$SPAWN_NAME" --task-file "$tf" --for-thread "$p" --thread-title "$t again" --json
  refused "a spawn with a name in use fails" "$p"
  show_json A "$p"
  n1=$(q msgcount "$SHOW")
  eq "nothing sent to the parent thread when the spawn fails" "$n0" "$n1" "$p"
  eq "no starting line of the failed spawn" 0 "$(q body_count "$SHOW" "starting: $SPAWN_NAME | $t again")" "$p"
}

scenario_12() {
  begin 12 "stop, start --continue, refresh"
  local seat c m kept tf threads_before threads_after running
  if [[ -z $SPAWN_NAME ]]; then
    local -a flags
    mapfile -t flags < <(spawn_flags)
    new_spawn_name || return
    tf=$(scratch_task)
    run_lc "" spawn "${flags[@]}" --name "$SPAWN_NAME" --task-file "$tf" --json
    SPAWNED+=("$SPAWN_NAME")
    ran "aweb spawn $SOUL as a scratch agent"
    ((RC == 0)) || return
    SPAWN_HOME=$(agent_field "$SPAWN_NAME" home)
  fi
  running=$(wait_running "$SPAWN_NAME" true "$RUN_WAIT")
  eq "$SPAWN_NAME runs after its spawn" true "$running"
  seat="$SPAWN_HOME/.aweb-standing-seat"
  if [[ $SPAWN_HOME != /* || ! -d $seat ]]; then
    script_error "find the new agent's identity home" "no .aweb-standing-seat in its home ($(val "$SPAWN_HOME"))"
    return
  fi

  open_thread "$SPAWN_NAME" "scratch $RUN 12 restart" "$(body "12, a thread with the spawned agent")"
  c=$CONV m=$MSG
  ran "A opens a thread with $SPAWN_NAME" "$c"
  is_uuid "$c" || return
  ok "$SPAWN_NAME takes a mail while it runs" "$([[ -n $(wait_read "$c" "$m" "$WAKE_WAIT") ]] && echo 1 || echo 0)" "the mail is still unread after ${WAKE_WAIT}s" "$c"
  run_as "$seat" mail threads --limit 100 --json
  threads_before=$(keep threads-before.json)
  eq "the thread is in $SPAWN_NAME's threads" 1 "$(q has_thread "$threads_before" "$c")" "$c"
  needs_person "an open question stays open after stop, start --continue and refresh" "not run: an agent's mail ask asks only the person it answers to, and the script sends nothing to a person; covered by TestOpenQuestionOutlivesARestart (mail_lines_test.go), which runs new commands from the same home and not the framework's verbs"

  run_lc "" stop "$SPAWN_NAME" --no-recursive --dir "$DIR" --json
  ran "aweb stop $SPAWN_NAME --no-recursive"
  eq "$SPAWN_NAME is stopped" false "$(wait_running "$SPAWN_NAME" false 120)"
  send_in "$c" "$(body "12, a mail sent while the agent is stopped")"
  m=$MSG
  ran "A sends while $SPAWN_NAME is stopped" "$c"
  sleep "$STOPPED_WAIT"
  show_json A "$c"
  eq "the mail waits unread while $SPAWN_NAME is stopped" "" "$(q msg "$SHOW" "$m" read_at)" "$c"

  run_lc "" start "$SPAWN_NAME" --continue --dir "$DIR" --json
  ran "aweb start $SPAWN_NAME --continue"
  eq "$SPAWN_NAME runs after the start" true "$(wait_running "$SPAWN_NAME" true "$RUN_WAIT")"
  ok "the mail sent while it was stopped wakes it after the start" "$([[ -n $(wait_read "$c" "$m" "$WAKE_WAIT") ]] && echo 1 || echo 0)" "the mail is still unread ${WAKE_WAIT}s after the start" "$c"
  run_as "$seat" mail threads --limit 100 --json
  threads_after=$(keep threads-after-start.json)
  kept=$(q missing "$threads_before" "$threads_after")
  ok "$SPAWN_NAME keeps its threads after the start" "$([[ -z $kept ]] && echo 1 || echo 0)" "missing: $kept" "$c"

  run_lc "" refresh "$SPAWN_NAME" --dir "$DIR" --json
  ran "aweb refresh $SPAWN_NAME"
  eq "$SPAWN_NAME runs after the refresh" true "$(wait_running "$SPAWN_NAME" true "$RUN_WAIT")"
  run_as "$seat" mail threads --limit 100 --json
  threads_after=$(keep threads-after-refresh.json)
  kept=$(q missing "$threads_before" "$threads_after")
  ok "$SPAWN_NAME keeps its threads after the refresh" "$([[ -z $kept ]] && echo 1 || echo 0)" "missing: $kept" "$c"
  send_in "$c" "$(body "12, a mail after the refresh")"
  m=$MSG
  ok "$SPAWN_NAME takes a mail after the refresh" "$([[ -n $(wait_read "$c" "$m" "$WAKE_WAIT") ]] && echo 1 || echo 0)" "the mail is still unread after ${WAKE_WAIT}s" "$c"
}

# --- 13. A mail to an agent that is busy --------------------------------------------------------------
#
# A mail that comes while the agent is in a turn waits in the agent's stream
# bridge until that turn ends (Joan's mail to the coordinator on 19 December
# 2026 waited 7 minutes; a developer's, hours). A check needs an agent that is
# in a turn while the mail comes, and stays in it: a real agent ends its turn
# when its model decides, so the script cannot make one, also with
# --with-lifecycle. The tests of the bridge make one, with a stand-in Claude
# that is in a turn for as long as the test says
# (framework/test/aweb-messaging-stream-bridge.test.mjs), and the channel's
# test makes the service fail.

BRIDGE_TEST=framework/test/aweb-messaging-stream-bridge.test.mjs
CHANNEL_TEST=packages/channel-core/test/channel_core_dispatch.test.ts

scenario_13() {
  begin 13 "a mail to an agent that is busy"
  covered "a mail that comes while the agent is in a turn is given to it after that turn, in order" "$BRIDGE_TEST, 'the first task, a chat and a typed line are turns whose text reaches nobody; turns keep their order' and 'a mail that waits behind a turn outlives a stop'"
  covered "a mail that waits is not lost when the agent is stopped or refreshed in its turn: the next start gives it, after its own prompt, one time" "$BRIDGE_TEST, 'a mail that waits behind a turn outlives a stop: the next bridge in the home gives it to Claude, in order, and one time'"
  covered "a mail that the channel hands over again while it waits is one turn" "$BRIDGE_TEST, 'a mail that the channel hands over again while it waits is one turn'"
  covered "marking a mail read when the service answers 503 is tried again, also across a stop" "$BRIDGE_TEST, 'marking a mail read is tried again when the service fails, and across a stop'"
  covered "a mail whose fetch fails (503) is presented by the next replay of unread mail, one time" "$CHANNEL_TEST, 'a mail whose fetch fails is not marked handed over, and the next unread replay presents it once'"
  covered "a mail whose fetch fails is read again after 2, 5, 15 and 30 s, and then waits for the next replay: no loop of requests" "$CHANNEL_TEST, 'a mail whose fetch fails is fetched again after 2 s, then 5 s, and is handed over once' and 'a fetch that keeps failing is tried five times in 52 s, and then waits for the next unread replay'"
  covered "the mails that wait are given in the order they were sent, the person's first, also across a stop" "$BRIDGE_TEST, 'the mails that wait are given in the order they were sent, the person's first'"
  covered "a mail of the agent's person that waits goes before the agents' mails; each keeps its order, also across a stop" "$BRIDGE_TEST, 'a mail of the seat's person that waits goes first: the person's keep their order, and so do the others'"
  covered "a mail of the person that comes while two agents' mails wait goes first, and the two keep their order" "$BRIDGE_TEST, 'a person's mail that comes while two agents' mails wait goes first, and the two keep their order'"
  covered "a turn that the agent starts by itself (a background task ended) answers no mail, and no mail is given while it runs" "$BRIDGE_TEST, 'a turn that Claude starts by itself answers nobody, and the bridge gives no mail while it runs'"
  covered "a mail that the agent takes in the middle of a turn of its own is answered by what follows only" "$BRIDGE_TEST, 'a mail that Claude takes in the middle of a turn of its own: only what Claude writes after it took it is the answer'"
  covered "an agent that is told to stop is given no more mail: what waits stays for the next start" "$BRIDGE_TEST, 'a bridge that stops gives Claude nothing more: a mail that waits stays in the home'"
  covered "one time: a mail that the agent read and did not take before a stop is given again; a mail it took is not" "$BRIDGE_TEST, 'one time: a mail that Claude read and did not take before a stop is given again; a mail it took is not'"
}

# --- 14. The card of a thread ---------------------------------------------------------------------

# card_of <conversation>: CARD is the file of A's `thread card --json`.
CARD=''
card_of() {
  as_a thread card --conversation-id "$1" --json
  CARD=$(keep "card-$RANDOM.json")
}

scenario_14() {
  begin 14 "The card of a thread, and what is owed in it"
  local s="scratch $RUN 14 card" c n0 list
  open_thread "$B_NAME" "$s" "$(body "14, a thread with a card")"
  c=$CONV
  ran "open the thread" "$c"
  is_uuid "$c" || return
  card_of "$c"
  ran "thread card" "$c"
  eq "the card's thread" "$c" "$(q get "$CARD" conversation_id)" "$c"
  eq "the card's title" "$s" "$(q get "$CARD" title)" "$c"
  eq "nothing is owed in a thread with no question, Task, point, agent or child" "[]" "$(q get "$CARD" owed)" "$c"
  eq "nothing that the card cannot tell" "[]" "$(q get "$CARD" cannot_tell)" "$c"
  eq "a thread in which nothing is owed is not open" "false" "$(q get "$CARD" open)" "$c"

  list=$'points: One to go\n<items boxes>\n<item>One</item>\n<item done>Two</item>\n</items>'
  send_in "$c" "$list"
  ran "send a list of points" "$c"
  show_json A "$c"
  n0=$(q msgcount "$SHOW")
  card_of "$c"
  eq "the open point is owed" '[{"kind": "point", "name": "One"}]' "$(q get "$CARD" owed)" "$c"
  eq "a thread in which a point is owed is open" "true" "$(q get "$CARD" open)" "$c"
  as_a thread card --conversation-id "$c"
  ok "the card's text says what is owed" "$(grep -qF -- '- the point One' <<<"$OUT" && echo 1 || echo 0)" "the client: $(words)" "$c"
  show_json A "$c"
  eq "the card sends nothing" "$n0" "$(q msgcount "$SHOW")" "$c"

  # A's organisation may name a Task reader or none, and no reader knows the
  # item: so only the item is checked here. TestReadCardTask has the rest.
  send_in "$c" "$(body "14, the thread has a Task")" --task "scratch-$RUN"
  ran "name the thread's Task" "$c"
  card_of "$c"
  eq "the card's Task" "scratch-$RUN" "$(q get "$CARD" task.item)" "$c"
  eq "the Task was not read as an item" "" "$(q get "$CARD" task.state)" "$c"
  covered "an open question, a Task in progress, an agent that runs and an open child are owed, and at their end nothing is" "cli/go/aweb/cmd/aweb/thread_card_test.go, TestThreadCardOnTheService"
  # The switch is in the organisation's own file, and it changes only threads with the person: the
  # script changes no file and sends nothing to a person.
  covered "where threads close by themselves, an agent's resolve, waiting state and idle state in a thread with its person are refused with what is owed, a start for a closed thread is refused, and the thread closes when nothing is owed" "cli/go/aweb/cmd/aweb/threads_close_test.go, TestThreadsCloseOnTheService"
  covered "where threads close by themselves, the stream bridge gives the thread's card with a mail of the person, and one line when the thread closes" "cli/go/aweb/cmd/aweb/stream_bridge_closing_test.go, TestStreamBridgeWhereThreadsCloseOnTheRealStack"
}

# --- 15. The verbs of a thread with the person ------------------------------------------------------

# Each verb writes only to the person that A answers to. Between A and B each
# is refused before anything is sent, and that is what runs here.
scenario_15() {
  begin 15 "The verbs of a thread with the person send nothing between two agents"
  local c n0 verb
  open_thread "$B_NAME" "scratch $RUN 15 verbs" "$(body "15, a thread for the verbs")"
  c=$CONV
  ran "open the thread" "$c"
  is_uuid "$c" || return
  if ((!CAN_ASK)); then
    show_json A "$c"
    n0=$(q msgcount "$SHOW")
    for verb in ask update points plan title; do
      case $verb in
        ask) as_a thread ask --conversation-id "$c" --question "Go?" --choice "Yes" --question "When?" --choice "Now" --json ;;
        update) as_a thread update --conversation-id "$c" --body "$(body "15, news")" --json ;;
        points) as_a thread update --conversation-id "$c" --point "One" --done "Two" --json ;;
        plan) as_a thread plan --conversation-id "$c" --body "$(body "15, a plan")" --json ;;
        title) as_a thread title --conversation-id "$c" --title "scratch $RUN 15 new title" --json ;;
      esac
      refused "$verb in a thread that is not with A's person" "$c"
      ok "the refusal of $verb is not_your_person" "$(grep -qF not_your_person <<<"$OUT $ERR" && echo 1 || echo 0)" "the client: $(words)" "$c"
    done
    show_json A "$c"
    eq "the refused verbs sent nothing" "$n0" "$(q msgcount "$SHOW")" "$c"
  fi
  as_a thread ask --question "Go?" --choice "Yes" --json
  refused "a question in no thread"
  ok "the refusal names aweb thread open" "$(grep -qF 'aweb thread open' <<<"$OUT $ERR" && echo 1 || echo 0)" "the client: $(words)"
  as_a thread open --title "scratch $RUN 15 no place" --body "$(body "15, never sent")" --json
  refused "a new thread that names no parent and no Task"
  covered "a thread opens in its place with several questions, one answer closes them all, and each wrong use is refused" "cli/go/aweb/cmd/aweb/thread_verbs_test.go, TestThreadOpenAndAskOnTheService"
  covered "news ends no message of the person; the points, the plan, the sign-off and the title of a thread" "cli/go/aweb/cmd/aweb/thread_verbs_test.go, TestThreadUpdatePlanAndTitleOnTheService"
  covered "where threads close by themselves, a title and a points line by hand are refused, and a verb in an archived or a moved thread" "cli/go/aweb/cmd/aweb/thread_verbs_test.go, TestThreadVerbsWhereThreadsCloseOnTheService"
}

# --- The run ---------------------------------------------------------------------------------------

if want 1; then scenario_1; fi
if want 2; then scenario_2; fi
if want 3; then scenario_3; fi
if want 4; then scenario_4; fi
if want 5; then scenario_5; fi
if want 6; then scenario_6; fi
if want 7; then scenario_7; fi
if want 8; then scenario_8; fi
if want 9; then scenario_9; fi
if want 10; then scenario_10; fi
if want 13; then scenario_13; fi
if want 14; then scenario_14; fi
if want 15; then scenario_15; fi
if ((LIFECYCLE)); then
  if want 11; then scenario_11; fi
  if want 12; then scenario_12; fi
fi

begin end "Resolve the run's threads, retire its agents"
cleanup

printf '\n%-6s %-76s %5s %5s %13s %8s\n' "" "Scenario" PASS FAIL NEEDS-PERSON COVERED
for key in "${ORDER[@]}"; do
  printf '%-6s %-76.76s %5d %5d %13d %8d\n' "$key" "${TITLE[$key]}" "${NPASS[$key]}" "${NFAIL[$key]}" "${NNEED[$key]}" "${NCOVERED[$key]:-0}"
done
printf '%-6s %-76s %5d %5d %13d %8d\n' "" "Total" "$TOTAL_PASS" "$TOTAL_FAIL" "$TOTAL_NEED" "$TOTAL_COVERED"
if ((TOTAL_NEED > 0)); then
  printf '\nNot run: %d checks need the person of A (mail ask asks only that person). This run proves nothing of them;\n' "$TOTAL_NEED"
  printf 'docs/contributing.md, "Thread scenarios", names the test that covers each.\n'
  for line in "${NEED_LIST[@]}"; do printf '  NEEDS-PERSON %s\n' "$line"; done
fi
if ((TOTAL_COVERED > 0)); then
  printf '\nNot run: %d checks need what the script cannot make (an agent in a turn, a fault of the service between two mails). The repository test that each line names covers it:\n' "$TOTAL_COVERED"
  for line in "${COVERED_LIST[@]}"; do printf '  COVERED %s\n' "$line"; done
fi
need_note=''
((TOTAL_NEED == 0)) || need_note="; $TOTAL_NEED checks need the person and were not run"
((TOTAL_ERROR == 0)) || need_note+="; $TOTAL_ERROR steps outside the client failed (ERROR lines), so some checks did not run"
if ((TOTAL_FAIL == 0 && TOTAL_ERROR > 0)); then
  printf 'Result: INCOMPLETE, run %s: no check failed%s\n' "$RUN" "$need_note"
  exit 3
fi
if ((TOTAL_FAIL == 0)); then
  printf 'Result: PASS, run %s%s\n' "$RUN" "$need_note"
  exit 0
fi
printf 'Result: FAIL, run %s: %d checks failed; each FAIL line above names its conversation%s\n' "$RUN" "$TOTAL_FAIL" "$need_note"
exit 1

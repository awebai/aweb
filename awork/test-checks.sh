# shellcheck shell=bash
# One command, and what it must give: for `source`, after test-base.sh. It gives
#   run <person> <arguments of awork>      prints and runs it; its output is in OUT, its exit in CODE
#   try <words> <command> [<arguments>]    the same for any other command; it prints the words
#   ok / refused <text> ...                the last one ended with 0 / 1, and OUT holds each text
#   result <0|1> <what was wanted>         one check of the script's own
#   finish                                 the last line, and the exit

FAILED=0
CHECKED=0
OUT=
CODE=0

title() { printf '\n── %s\n' "$1"; }

try() {
  printf '\n%s\n' "$1"; shift
  CODE=0
  OUT=$("$@" 2>&1 < /dev/null) || CODE=$?
  printf '%s\n' "$OUT" | sed 's/^/    /'
}

# AGENT is the name of the agent that writes for the person (AWORK_AGENT).
AGENT=
awork_as() {
  local who=$1; shift
  clean ${AGENT:+AWORK_AGENT="$AGENT"} AWORK_URL="$URL" AWORK_KEY="dev-$who" "$NODE" "$HERE/cli/bin/awork" "$@"
}
run() { try "[per-$1] awork$(printf ' %q' "${@:2}")" awork_as "$@"; }

result() {
  CHECKED=$((CHECKED + 1))
  if [ "$1" = 0 ]; then
    printf '  ok: %s\n' "$2"
  else
    printf '  NOT AS EXPECTED: wanted %s\n' "$2"
    FAILED=$((FAILED + 1))
  fi
}

# want <exit code> <text that the output holds> ...
want() {
  local code=$1 bad=0 text; shift
  [ "$CODE" = "$code" ] || bad=1
  for text in "$@"; do [[ $OUT == *"$text"* ]] || bad=1; done
  result "$bad" "exit $code$(printf ', "%s"' "$@")"
}
ok() { want 0 "$@"; }
refused() { want 1 "$@"; }

finish() {
  printf '\n'
  if [ "$FAILED" -gt 0 ]; then
    echo "$FAILED of $CHECKED checks are not as expected."
    exit 1
  fi
  echo "All $CHECKED checks are as expected."
}

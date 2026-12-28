# shellcheck shell=bash
# The test base, for `source`: an empty base in a throwaway folder and a server on a local port,
# with a dev key for each of three invented persons (dev-ana, dev-ben, dev-cora), for each of two
# admins (dev-admin-ana, dev-admin-ben) and for the export (dev-export). It gives
#   HERE  this folder             URL    the server
#   T     the throwaway folder    NODE   the node to run with
#   clean <command>               runs it with nothing of the person who runs this
#   load_rows, start_server, stop_server, and make_base for another base in a new folder DATA
#   ADMIN the admin of the direct commands; AWORK_ADMIN=act-admin-ben takes the other one
# MORE_ROWS names a file of rows that the base has from its start, beside test-base.jsonl.
# When the script that sources it ends, the server stops and the folder goes.
#
# It takes its programs from the PATH (needs.sh). The tests run on Linux, with bash 5.

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
cd "$HERE"
source ./needs.sh
need_node
need_omnigraph omnigraph omnigraph-server
need_any curl
needs_met
OMNIGRAPH=$(command -v omnigraph)
SERVER=$(command -v omnigraph-server)
NODE=$(node -p process.execPath)
# With systemd the server gets a unit of its own, so that nothing of it can stay.
IN_UNIT=1
systemd-run --user --scope --quiet true 2> /dev/null || IN_UNIT=
[ -n "$IN_UNIT" ] || echo 'There is no systemd for this user: the test server runs as a child of this script.'

T=$(mktemp -d /var/tmp/awork-test-XXXXXX)
UNIT=
SERVER_PID=
stop_server() {
  if [ -n "$SERVER_PID" ]; then
    if [ -n "$IN_UNIT" ]; then systemctl --user kill "$UNIT.scope" 2>/dev/null || true; else kill "$SERVER_PID" 2>/dev/null || true; fi
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=
  fi
}
cleanup() {
  local code=${1:-$?}
  trap - EXIT
  # A second signal must not end this before the folder is gone.
  trap '' INT TERM
  stop_server
  rm -rf -- "${T:?}"
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ── The base ────────────────────────────────────────────────────────────────

mkdir -p "$T/home" "$T/operator"
# Nothing of the person who runs this: no home, no settings, no key.
clean() { env -i PATH="$PATH" HOME="$T/home" OMNIGRAPH_HOME="$T/operator" "$@"; }

ADMIN=${AWORK_ADMIN:-act-admin-ana}
# DATA is the folder of the base that load_rows and start_server take.
DATA="$T/data"
make_base() { # a base with no row, in the new folder DATA
  mkdir "$DATA"
  if ! clean "$OMNIGRAPH" cluster apply --target "$DATA" --config graph --as "$ADMIN" --json > "$T/apply.out" 2>&1; then
    cat "$T/apply.out"; exit 1
  fi
}
make_base
# load_rows <file of rows>: a direct load, while no server runs. `append` takes only new rows:
# one that is there already refuses the whole file. Its output is in $T/load.out.
load_rows() {
  local code=0 lock
  clean "$OMNIGRAPH" load --target "$DATA" --graph work --data "$1" \
    --mode append --branch main --claim --as "$ADMIN" --yes > "$T/load.out" 2>&1 || code=$?
  # A direct load keeps its lock and names it. Only this one is released.
  lock=$(sed -n 's/.*cluster admission retained: .*lock_id=\([^. ]*\).*/\1/p' "$T/load.out" | tail -n 1)
  [ -z "$lock" ] || clean "$OMNIGRAPH" cluster force-unlock "$lock" --target "$DATA" > "$T/unlock.out" 2>&1
  return "$code"
}
cat test-base.jsonl ${MORE_ROWS:+"$MORE_ROWS"} > "$T/rows.jsonl"
load_rows "$T/rows.jsonl" || { cat "$T/load.out"; exit 1; }

PORT=$("$NODE" -e 'const s = require("node:net").createServer().listen(0, "127.0.0.1", () => { console.log(s.address().port); s.close(); })')
URL="http://127.0.0.1:$PORT"
# The server reads this file one time, when it starts.
KEYS="$T/keys.json"
printf '%s\n' '{"act-ana":"dev-ana","act-ben":"dev-ben","act-cora":"dev-cora","act-admin-ana":"dev-admin-ana","act-admin-ben":"dev-admin-ben","act-export":"dev-export"}' > "$KEYS"
chmod 600 "$KEYS"
STARTS=0
start_server() {
  STARTS=$((STARTS + 1))
  UNIT="awork-test-$$-$STARTS"
  local unit=()
  [ -z "$IN_UNIT" ] || unit=(systemd-run --user --scope --collect --quiet --unit="$UNIT")
  OMNIGRAPH_SERVER_BEARER_TOKENS_FILE="$KEYS" "${unit[@]}" "$SERVER" --cluster "file://$DATA" --bind "127.0.0.1:$PORT" > "$T/server.log" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 150); do
    curl -fsS "$URL/readyz" > /dev/null 2>&1 && return
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then break; fi
    sleep 0.2
  done
  cat "$T/server.log"
  exit 1
}
start_server

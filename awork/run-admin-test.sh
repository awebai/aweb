#!/usr/bin/env bash
# The proof of the two admins: each one can put in the rules and load rows, into a folder and through
# the running server. Then one takes the other out while the server runs. It also shows when a key
# leaves the server. It prints each command and its result, and ends with 0 only when all are as
# expected. Everything is in a throwaway folder.
#
#   ./run-admin-test.sh
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/needs.sh"
need_any openssl
source "$(dirname "${BASH_SOURCE[0]}")/test-base.sh"
source "$(dirname "${BASH_SOURCE[0]}")/test-checks.sh"
stop_server

# BUNDLE is what `cluster apply` takes: the one of this folder, which the test changes.
BUNDLE="$T/bundle"
cp -r graph "$BUNDLE"
CLUSTER_RULES="$BUNDLE/policies/cluster.policy.yaml"
GRAPH_RULES="$BUNDLE/policies/graph.policy.yaml"
one_more_field() { sed -i "s/^    part: enum(product, hosted, team)?\$/&\n    $1: String?/" "$BUNDLE/schema.pg"; }
# A row for a load: one more Area.
area() { sed -n "/\"type\":\"Area\"/{s/area-kite/area-$1/g;p}" test-base.jsonl > "$T/$1.jsonl"; }
# The words of a long answer that say how it went.
short() {
  local code=0
  "$@" > "$T/answer" 2>&1 || code=$?
  grep -oE '"status": *"[a-z]+"|"code": *"[a-z_]+"|denied action [^"]*' "$T/answer" | sort -u || true
  return "$code"
}

title 'Each admin changes the shape and loads, into the folder, while no server runs'
apply_as() { short clean "$OMNIGRAPH" cluster apply --target "$DATA" --config "$BUNDLE" --as "$1" --json; }
direct_load() { # direct_load <actor> <area>
  local ADMIN=$1 code=0
  area "$2"
  load_rows "$T/$2.jsonl" || code=$?
  grep -oE 'denied action .*|^loaded .*' "$T/load.out" || true
  return "$code"
}
one_more_field colour
try '[act-ana] cluster apply, with one more field' apply_as act-ana; refused "denied action 'schema_apply'"
try '[act-ana] a load' direct_load act-ana one; refused 'denied action'
try '[act-admin-ana] cluster apply, with one more field' apply_as act-admin-ana; ok '"status": "complete"'
try '[act-admin-ana] a load' direct_load act-admin-ana two; ok
one_more_field weight
try '[act-admin-ben] cluster apply, with another field' apply_as act-admin-ben; ok '"status": "complete"'
try '[act-admin-ben] a load' direct_load act-admin-ben three; ok

# ── Through the running server ───────────────────────────────────────────────

start_server
RUNS=$SERVER_PID
# `omnigraph` sends a key to an HTTPS address only.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj '/CN=127.0.0.1' \
  -addext 'subjectAltName=IP:127.0.0.1' -addext 'basicConstraints=critical,CA:FALSE' \
  -keyout "$T/relay.key" -out "$T/relay.pem" 2> /dev/null
"$NODE" tests/tls-relay.ts "$T/relay.pem" "$T/relay.key" "$PORT" "$T/relay.port" &
RELAY=$!
trap 'code=$?; kill "$RELAY" 2> /dev/null || true; cleanup "$code"' EXIT
for _ in $(seq 100); do [ -s "$T/relay.port" ] && break; sleep 0.05; done
cat > "$T/operator/config.yaml" << YAML
version: 1
targets:
  running:
    kind: server
    endpoint: https://127.0.0.1:$(cat "$T/relay.port")
    default_graph: work
    auth: {provider: token, source: {env: ADMIN_KEY}}
    transport: {tls: {ca: {mode: replace, file: $T/relay.pem}}}
YAML
served() { short clean ADMIN_KEY="$1" "$OMNIGRAPH" "${@:2}" --target running --json; }
served_apply() { served "$1" cluster apply --config "$BUNDLE"; }
served_load() { area "$2"; served "$1" load --mode append --data "$T/$2.jsonl" --branch main; }
# What the server answers to a read: 200, 403 (it knows the key, which may not) or 401 (it does not).
read_with() {
  clean curl -sS -o /dev/null -w '%{http_code}\n' "$URL/graphs/work/snapshot?branch=main" \
    -H "Authorization: Bearer $1" -H 'Omnigraph-Http-Api: 0.14'
}

title 'Each admin puts in rules and loads, while the server runs'
printf '\n# One more line.\n' >> "$GRAPH_RULES"
try '[act-ana] cluster apply' served_apply dev-ana; refused "denied action 'config_manage'"
try '[act-admin-ben] cluster apply' served_apply dev-admin-ben; ok '"status": "complete"'
try '[act-admin-ben] a load' served_load dev-admin-ben four; ok '"status": "published"'
sed -i 's/, act-admin-ben\([],]\)/\1/' "$CLUSTER_RULES" "$GRAPH_RULES"
result "$(grep -h -v '^#' "$CLUSTER_RULES" "$GRAPH_RULES" | grep -q act-admin-ben && echo 1 || echo 0)" 'act-admin-ben is in no group of the next rules'
try '[act-admin-ana] cluster apply, which takes act-admin-ben out' served_apply dev-admin-ana; ok '"status": "complete"'

title 'The one who is out is refused at once, and the other goes on'
try '[act-admin-ben] a read' read_with dev-admin-ben; ok 403
try '[act-admin-ben] a load' served_load dev-admin-ben five; refused '"code": "forbidden"'
cp graph/policies/*.yaml "$BUNDLE/policies/"
try '[act-admin-ben] cluster apply, to come back' served_apply dev-admin-ben; refused "denied action 'config_manage'"
try '[act-admin-ana] a load' served_load dev-admin-ana five; ok '"status": "published"'
run ana me; ok 'Ana (per-ana)'
result "$([ "$SERVER_PID" = "$RUNS" ] && kill -0 "$RUNS" && echo 0 || echo 1)" 'it is the same server: no restart'

title 'A key leaves the server at its next start, and not before'
sed -i 's/"dev-admin-ana"/"dev-admin-ana-2"/; s/"act-cora":"dev-cora",//' "$KEYS"
result "$(grep -q 'dev-cora\|"dev-admin-ana"' "$KEYS" && echo 1 || echo 0)" 'the file has no key for act-cora, and a new one for act-admin-ana'
sleep 3
try '[act-cora] the key that is not in the file' read_with dev-cora; ok 200
try '[act-admin-ana] the old key' read_with dev-admin-ana; ok 200
try '[act-admin-ana] the new key' read_with dev-admin-ana-2; ok 401
stop_server
start_server
try '[act-cora] the key that is not in the file, after a restart' read_with dev-cora; ok 401
try '[act-admin-ana] the old key, after a restart' read_with dev-admin-ana; ok 401
try '[act-admin-ana] the new key, after a restart' read_with dev-admin-ana-2; ok 200

finish

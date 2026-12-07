#!/bin/bash
# cap.sh <run-id>: a fresh capture at the probe head, for the evidence packet. Its own instance names
# (suffix = the run id's tail), its own hook log (truncated once at the start, never during the run),
# every raw answer kept under cap/<run-id>/.
P=$(cd "$(dirname "$0")" && pwd); cd "$P"
RUN=$1; S=${RUN##*-}; C="$P/cap/$RUN"; rm -rf "$C"; mkdir -p "$C/out"
KEY="local/$P/remotes/ws.git"
home() { ls -d "$P"/dep/agents/*/instances/"$1" 2>/dev/null; }
run() { local l=$1; shift; "$P/oats.sh" "$@" > "$C/out/$l.json" 2> "$C/out/$l.err"; local rc=$?; echo "$(date -u +%FT%TZ) $l exit=$rc :: oats ${*:2}" >> "$C/steps.log"; }
ws() { ./ws.sh "$1" "$2"; run "sync-$RANDOM" NEW sync --json; }
stopapply() { run "$1-stopplan" NEW instance stop "$1" --plan --json; local r; r=$(node -e 'console.log(require(process.argv[1]).result?.planRevision??"")' "$C/out/$1-stopplan.json"); run "$1-stop" NEW instance stop "$1" --apply --plan-revision "$r" --idempotency-key "$RUN-stop-$1" --json; }
upgrade() { run "$1-uplan" NEW instance upgrade "$1" --plan --json; local r; r=$(node -e 'console.log(require(process.argv[1]).result?.planRevision??"")' "$C/out/$1-uplan.json"); [ -n "$r" ] && run "$1-uapply" NEW instance upgrade "$1" --plan-revision "$r" --idempotency-key "$RUN-up-$1" --json; }
echo "run $RUN started $(date -u +%FT%TZ) kernel $(git -C <developer-home>/.work-aweb-core-probe rev-parse HEAD)" > "$C/steps.log"
: > hook-log; rm -rf home/fake-session
printf 'schemaVersion: 2\nworkspace: file://%s/remotes/ws.git\nlaunch-configs:\n  claude: { harness: claude }\n' "$P" > dep/oats-local.yaml
# A: a new aweb.core home: launched spawn, restart, upgrade (v1.33.0 -> v1.33.1), start; settings after the final start.
D9=d9-$S
ws v1.33.0 "    aweb.core: { from: package }"
run "$D9-spawn" NEW spawn dev --name "$D9" --work directory --harness claude --json
run "$D9-restart" NEW session restart --home "$(home $D9)" --json
ws v1.33.1 "    aweb.core: { from: package }"
stopapply "$D9"; upgrade "$D9"
run "$D9-start" NEW session start --home "$(home $D9)" --json
cp "$(home $D9)/.claude/settings.json" "$C/$D9.settings.json"; cp "$(home $D9)/instance.json" "$C/$D9.instance.json"
# B: sandboxed homes on the fake provider; readiness of both before and after the workspace names both ids.
C4=c4-$S; C4M=c4m-$S
ws v1.33.0 "    aweb.core: { from: package }"
run "$C4-spawn" NEW spawn prov-dev --name "$C4" --work directory --backend fake --launch-config claude --json
run "$C4M-spawn" NEW spawn prov-mixed --name "$C4M" --work directory --backend fake --launch-config claude --json
run "$C4-readiness-before" NEW readiness --home "$(home $C4)" --json
run "$C4M-readiness-before" NEW readiness --home "$(home $C4M)" --json
ws v1.33.0 "$(printf '    oats.core: { from: package }\n    aweb.core: { from: package }')"
run "$C4-readiness-after" NEW readiness --home "$(home $C4)" --json
run "$C4M-readiness-after" NEW readiness --home "$(home $C4M)" --json
run "$C4-restart" NEW session restart --home "$(home $C4)" --json
run "$C4M-restart" NEW session restart --home "$(home $C4M)" --json
run "c4x-$S-spawn" NEW spawn prov-dev --name "c4x-$S" --work directory --backend fake --launch-config claude --json
cp "$(home $C4M)/instance.json" "$C/$C4M.instance.json"; cp "$(home $C4)/instance.json" "$C/$C4.instance.json"
cp home/fake-session/calls.log "$C/acme-fake-calls.log" 2>/dev/null
# C: case 8. A 0.70.8 home on PRE (oats.core 2.17.0 + oats.setup); the lock moves oats.setup only (v1.32.9): the plan
# refuses; then P1: the core's copy and oats.setup move.
D8=d8-$S
ws v1.32.0 "    oats.core: { from: package }"
run "$D8-spawn" OLD spawn with-setup --name "$D8" --work directory --harness claude --json
sha() { shasum -a 256 "$(home $D8)/AGENTS.md" | cut -c1-64; }
echo "$(date -u +%FT%TZ) $D8 AGENTS.md sha256 at spawn $(sha)" >> "$C/steps.log"
ws v1.32.9 "    oats.core: { from: package }"
run "$D8-inspect" NEW inspect --home "$(home $D8)" --json
run "$D8-restart" NEW session restart --home "$(home $D8)" --json
echo "$(date -u +%FT%TZ) $D8 AGENTS.md sha256 after restart $(sha)" >> "$C/steps.log"
stopapply "$D8"; run "$D8-plan-v1.32.9" NEW instance upgrade "$D8" --plan --json
echo "$(date -u +%FT%TZ) $D8 AGENTS.md sha256 after the refused plan $(sha)" >> "$C/steps.log"
ws v1.33.0 "    oats.core: { from: package }"
upgrade "$D8"; run "$D8-start" NEW session start --home "$(home $D8)" --json
cp "$(home $D8)/instance.json" "$C/$D8.instance.json"; cp "$(home $D8)/AGENTS.md" "$C/$D8.AGENTS.md"
cp hook-log "$C/hook-log"
echo "run $RUN ended $(date -u +%FT%TZ)" >> "$C/steps.log"

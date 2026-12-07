#!/bin/bash
# live.sh <run-id>: in a new aweb.core home (a live stub session), run the recorded Claude hook commands as Claude
# would: the Notification group whose matcher is permission_prompt, then the Stop group, each command through
# /bin/sh -c with the event JSON on stdin, from the home; read the claim back with session inspect after each.
P=$(cd "$(dirname "$0")" && pwd); cd "$P"
RUN=$1; S=${RUN##*-}; C="$P/cap/$RUN"; rm -rf "$C"; mkdir -p "$C"
I=live-$S
printf 'schemaVersion: 2\nworkspace: file://%s/remotes/ws.git\nlaunch-configs:\n  claude: { harness: claude }\n' "$P" > dep/oats-local.yaml
./ws.sh v1.33.0 "    aweb.core: { from: package }"; ./oats.sh NEW sync --json > "$C/sync.json" 2>&1
echo "run $RUN started $(date -u +%FT%TZ) kernel $(git -C <developer-home>/.work-aweb-core-probe rev-parse HEAD)" > "$C/steps.log"
./oats.sh NEW spawn dev --name "$I" --work directory --harness claude --json > "$C/spawn.json" 2> "$C/spawn.err"; rc=$?; echo "spawn exit=$rc" >> "$C/steps.log"
H=$(ls -d "$P"/dep/agents/*/instances/"$I"); cp "$H/.claude/settings.json" "$C/settings.json"
inspect() { ./oats.sh NEW session inspect --home "$H" --json > "$C/inspect-$1.json" 2>&1; node -e 'const d=require(process.argv[1]); const r=d.result??{}; console.log(JSON.stringify({ at: new Date().toISOString(), running: r.running, waitingOnYou: r.waitingOnYou ?? null }))' "$C/inspect-$1.json" | tee -a "$C/readbacks.log"; }
inspect 0-before
# the recorded commands
node -e '
  const s = require(process.argv[1]), out = process.argv[2], fs = require("fs");
  const group = (ev, matcher) => (s.hooks[ev] ?? []).filter((g) => matcher === undefined || g.matcher === matcher).flatMap((g) => g.hooks.map((h) => h.command));
  fs.writeFileSync(out + "/notification-commands.txt", group("Notification", "permission_prompt").join("\n") + "\n");
  fs.writeFileSync(out + "/stop-commands.txt", group("Stop").join("\n") + "\n");
' "$C/settings.json" "$C"
SID=$(node -e 'console.log(require("crypto").randomUUID())')
printf '{"session_id":"%s","transcript_path":"%s/.claude/probe-transcript.jsonl","cwd":"%s","hook_event_name":"Notification","message":"Claude needs your permission to use Bash","notification_type":"permission_prompt"}\n' "$SID" "$H" "$H" > "$C/event-notification.json"
printf '{"session_id":"%s","transcript_path":"%s/.claude/probe-transcript.jsonl","cwd":"%s","hook_event_name":"Stop","stop_hook_active":false}\n' "$SID" "$H" "$H" > "$C/event-stop.json"
# The hook commands run as Claude Code runs them: /bin/sh -c <command>, the event JSON on stdin, from the home, with
# the harness process's own environment (the stub harness recorded it from the pane at its start).
# (the pane starts the harness just after the spawn answers: wait up to 10 s for its record)
node -e 'const f=process.argv[1], fs=require("fs"), t=Date.now(); (function w(){ if (fs.existsSync(f) || Date.now()-t>10000) return; setTimeout(w,100); })()' "$P/home/harness-env.$I.json"
cp "$P/home/harness-env.$I.json" "$C/harness-env.json"
runhooks() { node -e '
  const fs = require("fs"), { spawnSync } = require("child_process");
  const [cmds, ev, envFile, cwd, label, log] = process.argv.slice(1);
  const env = JSON.parse(fs.readFileSync(envFile, "utf8")), input = fs.readFileSync(ev);
  fs.readFileSync(cmds, "utf8").split("\n").filter(Boolean).forEach((cmd, i) => {
    const r = spawnSync("/bin/sh", ["-c", cmd], { cwd, env, input, timeout: 5000 });
    fs.appendFileSync(log, `${new Date().toISOString()} ${label} command ${i + 1} exit=${r.status} signal=${r.signal ?? "none"}\n`);
  });' "$1" "$2" "$C/harness-env.json" "$H" "$3" "$C/steps.log"; }
runhooks "$C/notification-commands.txt" "$C/event-notification.json" notification
inspect 1-after-notification
runhooks "$C/stop-commands.txt" "$C/event-stop.json" stop
inspect 2-after-stop
./oats.sh NEW instance events "$I" --json > "$C/events.json" 2>&1
./oats.sh NEW retire "$I" --json > "$C/retire.json" 2>&1; rc=$?; echo "retire exit=$rc home left: $(ls -d "$P"/dep/agents/*/instances/"$I" 2>/dev/null || echo none)" >> "$C/steps.log"
echo "run $RUN ended $(date -u +%FT%TZ)" >> "$C/steps.log"

#!/bin/bash
# case3.sh <run-id>: the published 0.70.8 kernel (OLD) with the prior package (v1.32.10) and with this one (v1.33.0),
# the workspace naming oats.core: one new home each, their AGENTS.md compared byte for byte. Then the workspace
# names aweb.core on v1.33.0: OLD refuses it by its floor (preview and spawn), and keeps no home.
P=$(cd "$(dirname "$0")" && pwd); cd "$P"
RUN=$1; S=${RUN##*-}; C="$P/cap/$RUN"; rm -rf "$C"; mkdir -p "$C/out"
home() { ls -d "$P"/dep/agents/*/instances/"$1" 2>/dev/null; }
run() { local l=$1; shift; "$P/oats.sh" "$@" > "$C/out/$l.json" 2> "$C/out/$l.err"; local rc=$?; echo "$(date -u +%FT%TZ) $l exit=$rc :: oats ${*:2}" >> "$C/steps.log"; }
echo "run $RUN started $(date -u +%FT%TZ); OLD $("$P/oats.sh" OLD version | head -1); package tags: $(git -C "$P/remotes/fw.git" for-each-ref --format='%(refname:short)=%(objectname:short)' refs/tags | tr '\n' ' ')" > "$C/steps.log"
# Each soul: one home per package, under one instance name (the first retired before the second), so the two
# AGENTS.md compare byte for byte. Souls: dev (the core alone) and with-setup (the core and oats.setup).
for SOUL in dev with-setup; do
N=c3-$SOUL-$S
for tag in v1.32.10 v1.33.0; do
  ./ws.sh $tag "    oats.core: { from: package }"; run "sync-$tag" OLD sync --json
  node -e 'const p=require(process.argv[1]).packages["oats.framework"]; console.log(new Date().toISOString(), "lock oats.framework", p.version, p.commit.slice(0,8), "capabilities", p.capabilities.join(","))' "$P/dep/oats-lock.json" >> "$C/steps.log"
  run "$N-$tag-spawn" OLD spawn $SOUL --name "$N" --work directory --harness claude --no-launch --json
  cp "$(home $N)/AGENTS.md" "$C/$N-$tag.AGENTS.md"; cp "$(home $N)/instance.json" "$C/$N-$tag.instance.json"
  echo "$(date -u +%FT%TZ) $N on $tag modules: $(node -e 'const m=require(process.argv[1]).modules; console.log(Object.entries(m).map(([k,v])=>k+" "+(v.from?.version??"?")).join(", "))' "$C/$N-$tag.instance.json"); AGENTS.md sha256 $(shasum -a 256 < "$C/$N-$tag.AGENTS.md" | cut -c1-64)" >> "$C/steps.log"
  run "$N-$tag-retire" OLD retire "$N" --json
done
if cmp -s "$C/$N-v1.32.10.AGENTS.md" "$C/$N-v1.33.0.AGENTS.md"; then echo "$SOUL: AGENTS.md v1.32.10 vs v1.33.0 under OLD: IDENTICAL, byte for byte ($(wc -c < "$C/$N-v1.33.0.AGENTS.md" | tr -d ' ') bytes)" >> "$C/steps.log";
else echo "$SOUL: AGENTS.md v1.32.10 vs v1.33.0 under OLD: DIFFERENT" >> "$C/steps.log"; diff "$C/$N-v1.32.10.AGENTS.md" "$C/$N-v1.33.0.AGENTS.md" > "$C/$SOUL-agents.diff"; fi
done
N=c3-aweb-$S
./ws.sh v1.33.0 "    aweb.core: { from: package }"; run "sync-aweb" OLD sync --json
run "$N-preview" OLD spawn dev --name "$N" --work directory --harness claude --preview --json
run "$N-spawn" OLD spawn dev --name "$N" --work directory --harness claude --no-launch --json
echo "$(date -u +%FT%TZ) $N home after the refused spawn: $(home $N || echo none)" >> "$C/steps.log"
for l in "$N-preview" "$N-spawn"; do node -e 'const d=require(process.argv[1]); console.log(new Date().toISOString(), process.argv[2], "ok="+d.ok, d.error?.code??"", (d.error?.message??"").slice(0,300))' "$C/out/$l.json" "$l" >> "$C/steps.log"; done
echo "run $RUN ended $(date -u +%FT%TZ)" >> "$C/steps.log"

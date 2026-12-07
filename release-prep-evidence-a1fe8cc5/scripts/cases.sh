#!/bin/bash
# cases.sh <run-id>: the companion's four evidence cases on the CAND kernel and its own package (v1.33.0).
P=$(cd "$(dirname "$0")" && pwd); cd "$P"
RUN=$1; S=${RUN##*-}; O="$P/cap/$RUN"; rm -rf "$O"; mkdir -p "$O"
log() { echo "$*" | tee -a "$O/steps.log"; }
home() { ls -d "$P"/$1/agents/*/instances/"$2" 2>/dev/null; }
mods() { node -e 'const j=require(process.argv[1]+"/instance.json"); console.log(Object.entries(j.modules).map(([n,m])=>`${n}(${m.from.kind}${m.from.version?" "+m.from.version:""})`).join(" "))' "$1"; }
warns() { node -e 'let t=require("fs").readFileSync(process.argv[1],"utf8"); let d; try { d=JSON.parse(t) } catch { console.log("unparsable"); process.exit() } const w=(d.warnings??d.result?.warnings??[]).map(x=>typeof x==="string"?x:(x.code+": "+x.message)).filter(x=>!/folder trust/.test(x)); console.log("ok="+d.ok, d.error?.code??"", (d.error?.message??"").slice(0,240), JSON.stringify(w)) ' "$1"; }
log "run $RUN $(date -u +%FT%TZ); CAND $(./oats.sh CAND version | head -1); OLD $(./oats.sh OLD version | head -1); B31 $(./oats.sh B31 version | head -1); remote tag framework/v1.33.0 -> $(git -C remotes/aweb.git rev-parse "framework/v1.33.0^{commit}"), package tree $(git -C remotes/aweb.git rev-parse "framework/v1.33.0:framework/oats-package")"
log "######## 0. the package-resolution receipt (workspace pins the bare version; the catalog override is the shipped catalog with the disposable remote)"
./ws.sh v1.33.0 "    aweb.core: { from: package }"
CATALOG="$P/catalog-untagged.json" ./oats.sh CAND sync --json > "$O/0-sync-untagged.json" 2>&1; log "sync against the remote WITHOUT framework/v1.33.0: exit=$? $(warns "$O/0-sync-untagged.json")"
node -e 'const d=require(process.argv[1]); console.log("  verbatim: " + d.error?.code + ": " + d.error?.message)' "$O/0-sync-untagged.json" | tee -a "$O/steps.log"
log "  lock after the refusal: $(ls "$P/dep/oats-lock.json" 2>/dev/null || echo none)"
./oats.sh CAND sync --json > "$O/0-sync.json" 2>&1; log "sync against the remote WITH framework/v1.33.0: exit=$? $(warns "$O/0-sync.json")"
cp "$P/dep/oats-lock.json" "$O/0-oats-lock.json"
node -e 'const l=require(process.argv[1]); const e=l.packages["oats.framework"]; console.log("  lock oats.framework:", JSON.stringify(e))' "$P/dep/oats-lock.json" | tee -a "$O/steps.log"
log "  the remote: framework/v1.33.0 peels to $(git -C remotes/aweb.git rev-parse 'framework/v1.33.0^{commit}'); its framework/oats-package tree $(git -C remotes/aweb.git rev-parse 'framework/v1.33.0:framework/oats-package')"
log "######## 1. a spawn for each spelling (workspace default aweb.core from the package)"
./ws.sh v1.33.0 "    aweb.core: { from: package }"; ./oats.sh CAND sync --json > "$O/1-sync.json" 2>&1; log "sync: $(warns "$O/1-sync.json")"
node -e 'const l=require(process.argv[1]); for (const [id,p] of Object.entries(l.packages)) console.log("lock:", id, p.version, p.capabilities.join(","))' "$P/dep/oats-lock.json" | tee -a "$O/steps.log"
for s in names-aweb names-oats; do
  ./oats.sh CAND spawn $s --name $s-$S --work directory --harness claude --no-launch --json > "$O/1-$s.json" 2> "$O/1-$s.err"; log "spawn $s exit=$? $(warns "$O/1-$s.json")"
  h=$(home dep $s-$S); log "  modules: $(mods "$h")"; ls "$h/.oats/modules" > "$O/1-$s-modules.txt"
done
log "######## 2. the standalone default (standalone: the member; the catalog override is the shipped catalog with the disposable remote)"
./oats.sh CAND --sa sync --json > "$O/2-sync.json" 2>&1; log "sync: $(warns "$O/2-sync.json")"
node -e 'const l=require(process.argv[1]); for (const [id,p] of Object.entries(l.packages)) console.log("lock:", id, p.version, p.capabilities.join(","))' "$P/dep-sa/oats-lock.json" | tee -a "$O/steps.log"
./oats.sh CAND --sa spawn dev --name sa-$S --work directory --harness claude --no-launch --json > "$O/2-spawn.json" 2> "$O/2-spawn.err"; log "spawn dev (standalone) exit=$? $(warns "$O/2-spawn.json")"
log "  modules: $(mods "$(home dep-sa sa-$S)")"
log "######## 3. a filled messaging slot and a capability with requiresLayers: [messaging]"
./oats.sh CAND spawn layered --name layered-$S --work directory --harness claude --no-launch --json > "$O/3-spawn.json" 2> "$O/3-spawn.err"; log "spawn layered exit=$? $(warns "$O/3-spawn.json")"
log "  acme.threads declares compatibility.oats $(node -p "require(\"$P/seed-ws/capabilities/acme-threads/oats.json\").compatibility.oats")"
h=$(home dep layered-$S); log "  modules: $(mods "$h")"; log "  AGENTS.md carries the threads inject: $(grep -c '^## Threads (evidence)$' "$h/AGENTS.md")"
log "######## 4. an existing sandboxed provider home (soul names oats.core), spawned by OLD 0.70.8 with the prior package (framework/v1.32.0, 4ec836e5); restarted"
./ws.sh v1.32.0 "    oats.core: { from: package }"; ./oats.sh OLD sync --json > "$O/4-sync-prior.json" 2>&1; log "sync (OLD, v1.32.0): $(warns "$O/4-sync-prior.json")"
rm -f "$P/home/fake-session/calls.log"
./oats.sh OLD spawn prov --name prov-$S --work directory --backend fake --launch-config claude --json > "$O/4-spawn.json" 2> "$O/4-spawn.err"; log "spawn prov (OLD) exit=$? $(warns "$O/4-spawn.json")"
H4=$(home dep prov-$S); log "  modules: $(mods "$H4")"
sandbox() { node -e 'const fs=require("fs"); const f=process.argv[1]; const ls=fs.existsSync(f)?fs.readFileSync(f,"utf8").trim().split("\n").map(JSON.parse).filter(c=>c.verb==="launch"):[]; console.log(ls.length? JSON.stringify(ls.at(-1).request.input.sandbox):"no launch")' "$P/home/fake-session/calls.log"; }
log "  spawn's launch sandbox: $(sandbox)"
restart() { rm -f "$P/home/fake-session/calls.log"; ./oats.sh $1 session restart --home "$H4" --json > "$O/4-restart-$2.json" 2>&1; log "restart ($1, $2): $(warns "$O/4-restart-$2.json")"; log "  its launch's sandbox: $(sandbox)"; cp "$P/home/fake-session/calls.log" "$O/4-calls-$2.log" 2>/dev/null; }
restart OLD prior-package
./ws.sh v1.33.0 "    oats.core: { from: package }"; ./oats.sh CAND sync --json > "$O/4-sync-own.json" 2>&1; log "sync (CAND, v1.33.0): $(warns "$O/4-sync-own.json")"
./oats.sh CAND status --json > /dev/null 2>&1
restart B31 own-package-31100c63
restart CAND own-package-candidate
log "######## cleanup"
for i in names-aweb-$S names-oats-$S layered-$S prov-$S; do ./oats.sh CAND retire $i --json > "$O/retire-$i.json" 2>&1; log "retire $i exit=$?"; done
./oats.sh CAND --sa retire sa-$S --json > "$O/retire-sa.json" 2>&1; log "retire sa-$S exit=$?"
tmux -S "$P/t/tmux-$(id -u)/oats" kill-server 2>/dev/null; ls "$P/t" | head -3
log "run $RUN ended $(date -u +%FT%TZ)"

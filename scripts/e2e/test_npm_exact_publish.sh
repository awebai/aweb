#!/usr/bin/env bash
# Self-test for scripts/npm-exact-publish.sh; network stays on owned loopback.
#
#   green: pack-inspect stages one tgz from a coherent package and reports
#          its digest; publish-exact gives npm an absolute physical file path
#          without changing the staged bytes
#   reds:  declared version mismatch, missing declared main entry inside
#          the tgz, a files[] entry with no content in the tgz, and
#          missing/non-file tgz paths

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LANE="$ROOT/scripts/npm-exact-publish.sh"
PASS=0

fail() { printf 'SELFTEST FAIL: %s\n' "$1" >&2; exit 1; }
ok() { printf 'ok   %s\n' "$1"; PASS=$((PASS + 1)); }
file_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'
  fi
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

make_fixture() {
  rm -rf "$tmp/pkg"
  mkdir -p "$tmp/pkg/dist"
  cat > "$tmp/pkg/package.json" <<'EOF'
{
  "name": "@awebai/lane-fixture",
  "version": "1.2.3",
  "main": "./dist/index.js",
  "files": ["dist", "README.md"]
}
EOF
  echo 'module.exports = 1' > "$tmp/pkg/dist/index.js"
  echo 'fixture' > "$tmp/pkg/README.md"
}

# ── green: coherent package stages exactly one inspected tgz ────────
make_fixture
out="$(bash "$LANE" pack-inspect --dir "$tmp/pkg" --version 1.2.3 --out "$tmp/staged")" \
  || fail "pack-inspect refused a coherent package: $out"
grep -q "sha256" <<<"$out" || fail "pack-inspect did not report a digest: $out"
[[ -f "$tmp/staged/awebai-lane-fixture-1.2.3.tgz" ]] \
  || fail "staged tgz missing from the out directory"
ok "pack-inspect stages a coherent package and reports its digest"

expect_refusal() {
  local label="$1" needle="$2"; shift 2
  local out
  if out="$(bash "$LANE" "$@" 2>&1)"; then
    fail "$label: accepted what it must refuse"
  fi
  grep -qi "$needle" <<<"$out" \
    || fail "$label: refusal does not name the item ($needle): $out"
  ok "$label refused, naming: $needle"
}

# ── red: declared version does not match the package ────────────────
make_fixture
expect_refusal "version mismatch" "version" \
  pack-inspect --dir "$tmp/pkg" --version 9.9.9 --out "$tmp/staged-red"

# ── red: declared main entry missing from the packed bytes ──────────
make_fixture
rm "$tmp/pkg/dist/index.js"
expect_refusal "missing main entry" "dist/index.js" \
  pack-inspect --dir "$tmp/pkg" --version 1.2.3 --out "$tmp/staged-red"

# ── red: a files[] entry contributes nothing to the tgz ─────────────
make_fixture
rm "$tmp/pkg/README.md"
expect_refusal "empty files entry" "README.md" \
  pack-inspect --dir "$tmp/pkg" --version 1.2.3 --out "$tmp/staged-red"

# ── publish-exact: npm receives only an absolute physical file path ─
staged="$tmp/staged/awebai-lane-fixture-1.2.3.tgz"
mkdir -p "$tmp/fake-bin"
cat > "$tmp/fake-bin/npm" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
: "${NPM_ARGV_LOG:?}"
printf '%s\0' "$@" > "$NPM_ARGV_LOG"
EOF
chmod +x "$tmp/fake-bin/npm"

assert_published_path() {
  local label="$1" supplied="$2" expected="$3"
  local log="$tmp/npm-argv-$PASS"
  local before after
  before="$(file_sha256 "$expected")"
  (
    cd "$tmp"
    PATH="$tmp/fake-bin:$PATH" NPM_ARGV_LOG="$log" \
      bash "$LANE" publish-exact --tgz "$supplied"
  ) || fail "$label: publish-exact refused a valid tgz"
  after="$(file_sha256 "$expected")"
  [[ "$after" == "$before" ]] || fail "$label: publish-exact changed the tgz bytes"
  python3 - "$log" "$expected" <<'PY'
import os
import sys

args = open(sys.argv[1], "rb").read().split(b"\0")
if args and args[-1] == b"":
    args.pop()
args = [arg.decode() for arg in args]
expected = os.path.realpath(sys.argv[2])
if args != ["publish", expected, "--ignore-scripts", "--access", "public", "--tag", "latest"]:
    raise SystemExit(f"npm argv {args!r} does not name exact physical tgz {expected!r}")
if not os.path.isabs(args[1]):
    raise SystemExit(f"npm tgz argument is not absolute: {args[1]!r}")
PY
  ok "$label"
}

relative_staged="staged/$(basename "$staged")"
assert_published_path "publish-exact canonicalizes a relative tgz without package-spec interpretation" \
  "$relative_staged" "$staged"
assert_published_path "publish-exact preserves an absolute tgz path" "$staged" "$staged"
mkdir -p "$tmp/staged with spaces"
spaced="$tmp/staged with spaces/package file.tgz"
cp "$staged" "$spaced"
assert_published_path "publish-exact canonicalizes a tgz path with spaces" \
  "staged with spaces/package file.tgz" "$spaced"
ln -s "$staged" "$tmp/staged-link.tgz"
assert_published_path "publish-exact resolves an absolute tgz symlink to its physical file" \
  "$tmp/staged-link.tgz" "$staged"
expect_refusal "missing tgz path" "regular file\|existing" \
  publish-exact --tgz "$tmp/missing.tgz"
expect_refusal "non-file tgz path" "regular file\|existing" \
  publish-exact --tgz "$tmp"

# ── package-profile fixtures ────────────────────────────────────────
CHANNEL_MARKERS='const stableID = certificateStableID || identityStableID
case "app_event"
kind: "app"
stableIdentityStateHash
seq>1 requires rotate_key operation
did:aw not derived from genesis key
verifyStableIdentityViaFullLog
pin store is empty or has no document
msg.encrypted_envelope != null
msg.subject = decrypted.subject
msg.body = decrypted.body
["--team", options.teamID.trim()]
selected active team ${config.teamID} is missing certificate signing authentication
event stream local deadline reached
event stream heartbeat timed out
function sleep(ms, signal) {
  signal.removeEventListener("abort", onAbort);
}
{ name: "aweb-channel", version: "0.1.0" }'
SENTINEL='aweb-channel-core-security/did-log-genesis-bound-v2+full-log-v1+pinstore-fail-closed-v1'
SKILLS="$(node "$ROOT/scripts/skill-packaging.mjs" list)"

# The standing Pi edition runs its seat's bound client; its bundle carries
# that client's markers and none of an in-process event stream.
PI_STANDING_MARKERS='AWEB_STANDING_CLIENT
"channel", "stdio"
"mail", "ack"
decrypted === "false"'

make_profile_fixture() {
  # $1 profile, then flags: --no-sentinel, --drop-skill <name>, --extra-skill <name>
  local profile="$1"; shift
  local sentinel="$SENTINEL" drop='' extra='' plugin=coherent markers="$CHANNEL_MARKERS" unsafe_merge='' mcp_name='aweb-channel' pi_skills=''
  local dependencies=''
  [[ "$profile" == "pi-standing" ]] && markers="$PI_STANDING_MARKERS"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --no-sentinel) sentinel=''; shift ;;
      --drop-skill) drop="$2"; shift 2 ;;
      --extra-skill) extra="$2"; shift 2 ;;
      --plugin) plugin="$2"; shift 2 ;;
      --mcp-name) mcp_name="$2"; shift 2 ;;
      --drop-trust-boundary)
        markers="$(printf '%s\n' "$markers" | grep -v 'msg.encrypted_envelope != null')"
        shift
        ;;
      --drop-mcp-runtime-name)
        markers="$(printf '%s\n' "$markers" | grep -v 'name: "aweb-channel"')"
        shift
        ;;
      --drop-local-deadline)
        markers="$(printf '%s\n' "$markers" | grep -v 'event stream local deadline reached')"
        shift
        ;;
      --drop-inactivity-watchdog)
        markers="$(printf '%s\n' "$markers" | grep -v 'event stream heartbeat timed out')"
        shift
        ;;
      --drop-backoff-cleanup)
        markers="$(printf '%s\n' "$markers" | grep -v 'removeEventListener("abort", onAbort)')"
        shift
        ;;
      --unsafe-decrypt-merge) unsafe_merge='Object.assign(msg, decrypted)'; shift ;;
      --pi-skills) pi_skills="$2"; shift 2 ;;
      --drop-standing-ack)
        markers="$(printf '%s\n' "$markers" | grep -v '"mail", "ack"')"
        shift
        ;;
      --own-event-stream)
        markers="$(printf '%s\nevent stream heartbeat timed out\n' "$markers")"
        shift
        ;;
      --aw-dependency) dependencies='"dependencies": {"@awebai/aw": "^1.36.35"},'; shift ;;
    esac
  done
  rm -rf "$tmp/prof"; mkdir -p "$tmp/prof/dist"
  local pi_metadata='"pi": {"skills": []},'
  local files='"dist", "README.md"'
  case "$profile" in
    channel)
      printf '%s\n%s\n%s\n' "$markers" "$sentinel" "$unsafe_merge" > "$tmp/prof/dist/index.js"
      printf '{"mcpServers": {"%s": {"command": "node"}}}\n' "$mcp_name" > "$tmp/prof/.mcp.json"
      files='"dist", ".mcp.json", "README.md"'
      case "$plugin" in
        coherent)
          mkdir -p "$tmp/prof/.claude-plugin"
          printf '{"name": "fixture", "version": "1.2.3"}\n' > "$tmp/prof/.claude-plugin/plugin.json"
          files='"dist", ".mcp.json", ".claude-plugin", "README.md"'
          ;;
        mismatched)
          mkdir -p "$tmp/prof/.claude-plugin"
          printf '{"name": "fixture", "version": "9.9.9"}\n' > "$tmp/prof/.claude-plugin/plugin.json"
          files='"dist", ".mcp.json", ".claude-plugin", "README.md"'
          ;;
        missing) ;;
      esac
      ;;
    pi|pi-standing)
      printf '%s\n%s\n' "$markers" "$unsafe_merge" > "$tmp/prof/dist/index.js"
      files='"dist", "README.md"'
      ;;
    skills)
      mkdir -p "$tmp/prof/.claude-plugin"
      printf '{"name": "fixture", "version": "1.2.3"}\n' > "$tmp/prof/.claude-plugin/plugin.json"
      files='".claude-plugin", "skills", "README.md"'
      pi_metadata='"pi": {"skills": ["./skills"]},'
      ;;
  esac
  [[ -z "$pi_skills" ]] || pi_metadata="\"pi\": {\"skills\": $pi_skills},"
  if [[ "$profile" == "skills" ]]; then
    local s
    for s in $SKILLS $extra; do
      [[ "$s" == "$drop" ]] && continue
      mkdir -p "$tmp/prof/skills/$s"
      echo "skill" > "$tmp/prof/skills/$s/SKILL.md"
    done
  fi
  if [[ "$profile" != "skills" && -n "$extra" ]]; then
    mkdir -p "$tmp/prof/skills/$extra"
    echo "skill" > "$tmp/prof/skills/$extra/SKILL.md"
    files="$files, \"skills\""
  fi
  local main='"main": "./dist/index.js",'
  [[ "$profile" == "skills" ]] && main=''
  cat > "$tmp/prof/package.json" <<EOF
{
  "name": "@awebai/profile-fixture",
  "version": "1.2.3",
  $main
  $pi_metadata
  $dependencies
  "files": [$files]
}
EOF
  echo "fixture" > "$tmp/prof/README.md"
}

profile_case() {
  # $1 label, $2 profile, $3 expect (ok|refuse), $4 needle, rest fixture flags
  local label="$1" profile="$2" expect="$3" needle="$4"; shift 4
  make_profile_fixture "$profile" "$@"
  rm -rf "$tmp/prof-out"
  local out
  if out="$(bash "$LANE" pack-inspect --dir "$tmp/prof" --version 1.2.3       --out "$tmp/prof-out" --profile "$profile" --source-root "$ROOT" 2>&1)"; then
    [[ "$expect" == "ok" ]] || fail "$label: accepted what it must refuse"
  else
    [[ "$expect" == "refuse" ]] || fail "$label: refused a coherent fixture: $out"
    grep -qi "$needle" <<<"$out"       || fail "$label: refusal does not name the item ($needle): $out"
  fi
  ok "$label"
}

profile_case "channel profile accepts coherent fixture" channel ok ""
profile_case "channel profile refuses missing sentinel" channel refuse "sentinel\|contract" --no-sentinel
profile_case "channel profile refuses missing plugin manifest" channel refuse "plugin" --plugin missing
profile_case "channel profile refuses mismatched plugin version" channel refuse "plugin" --plugin mismatched
profile_case "channel profile refuses the retired bare MCP server name" channel refuse "aweb-channel" --mcp-name aweb
profile_case "channel profile refuses a bundle without the final MCP runtime name" channel refuse "runtime MCP server" --drop-mcp-runtime-name
profile_case "channel profile refuses missing authenticated trust boundary" channel refuse "encrypted_envelope" --drop-trust-boundary
profile_case "channel profile refuses trust-field overwrite merge" channel refuse "overwrite" --unsafe-decrypt-merge
profile_case "pi profile accepts coherent fixture" pi ok ""
profile_case "pi profile refuses bundled skills" pi refuse "skills" --extra-skill extra-skill
profile_case "pi profile refuses missing authenticated trust boundary" pi refuse "encrypted_envelope" --drop-trust-boundary
profile_case "pi profile refuses trust-field overwrite merge" pi refuse "overwrite" --unsafe-decrypt-merge
profile_case "pi profile refuses missing local stream deadline" pi refuse "local event-stream deadline" --drop-local-deadline
profile_case "pi profile refuses missing inactivity watchdog" pi refuse "byte-inactivity watchdog" --drop-inactivity-watchdog
profile_case "pi profile refuses missing settled backoff cleanup" pi refuse "backoff abort-listener cleanup" --drop-backoff-cleanup
profile_case "pi-standing profile accepts coherent fixture" pi-standing ok ""
profile_case "pi-standing profile refuses bundled skills" pi-standing refuse "skills" --extra-skill extra-skill
profile_case "pi-standing profile refuses acknowledgment outside the bound client" pi-standing refuse "acknowledgment through the client" --drop-standing-ack
profile_case "pi-standing profile refuses an event stream of its own" pi-standing refuse "second event stream" --own-event-stream
profile_case "pi-standing profile refuses a dependency on aw" pi-standing refuse "@awebai/aw" --aw-dependency
profile_case "pi profile still accepts its aw dependency" pi ok "" --aw-dependency
profile_case "skills profile accepts shipped set" skills ok ""
profile_case "skills profile refuses hidden skills discovery" skills refuse "pi.skills" --pi-skills '[]'
profile_case "pi profile refuses automatic skills discovery" pi refuse "pi.skills" --pi-skills '["./skills"]'
profile_case "skills profile refuses missing tasks skill" skills refuse "skill set" --drop-skill aweb-tasks
profile_case "channel profile refuses configure skill" channel refuse "skills" --extra-skill configure
profile_case "skills profile refuses an extra skill dir" skills refuse "skill set" --extra-skill extra-skill

# ── post-action readback requires an earlier publish or adopt ──
expect_refusal "readback requires an earlier publish/adopt" "post-action" \
  verify-published-bounded --tgz "$staged" --package '@awebai/lane-fixture' --version 1.2.3

# ── committed metadata and ZIP source/output contract ───────────────
node - "$ROOT" <<'NODE'
const fs = require('fs');
const root = process.argv[2];
for (const dir of ['packages/channel', 'packages/claude-skills']) {
  const pkg = JSON.parse(fs.readFileSync(`${root}/${dir}/package.json`));
  const plugin = JSON.parse(fs.readFileSync(`${root}/${dir}/.claude-plugin/plugin.json`));
  if (pkg.version !== plugin.version) {
    throw new Error(`${dir} committed plugin ${plugin.version} != package ${pkg.version}`);
  }
}
NODE
ok "committed packages/channel/skills plugin versions equal package versions"

python3 - "$ROOT" <<'PYSKILLS'
import json
import os
import sys

root = sys.argv[1]
default = set(json.load(open(os.path.join(root, "skills", "shipped.json"))))
# No internal-only skills remain; every canonical directory ships in the default
# set. The gate still requires each one to be classified explicitly, so a new
# directory cannot silently ship nowhere.
internal = set()
canonical = {
    name
    for name in os.listdir(os.path.join(root, "skills"))
    if os.path.isfile(os.path.join(root, "skills", name, "SKILL.md"))
}
if default & internal:
    raise SystemExit("default and internal skill sets overlap")
if canonical != default | internal:
    raise SystemExit(
        "canonical skills must be explicitly default or internal: "
        f"canonical={sorted(canonical)} default={sorted(default)} "
        f"internal={sorted(internal)}"
    )
PYSKILLS
ok "every canonical skill is explicitly default-shipped or internal"

ziproot="$tmp/zip-repo"
mkdir -p "$ziproot/packages/claude-ai-skills" "$ziproot/skills" "$ziproot/scripts"
cp "$ROOT/skills/shipped.json" "$ziproot/skills/"
cp "$ROOT/scripts/skill-packaging.mjs" "$ziproot/scripts/"
cp "$ROOT/packages/claude-ai-skills/build-zips.sh" "$ziproot/packages/claude-ai-skills/"
for skill in $SKILLS; do
  mkdir -p "$ziproot/skills/$skill/references"
  printf '%s\n' "$skill" > "$ziproot/skills/$skill/SKILL.md"
  printf '%s\n' "$skill-ref" > "$ziproot/skills/$skill/references/ref.md"
done
(cd "$ziproot/packages/claude-ai-skills" && ./build-zips.sh >/dev/null)
python3 - "$ziproot" <<'PYZIP'
import json, os, sys, zipfile
root = sys.argv[1]
expected = set(json.load(open(os.path.join(root, "skills", "shipped.json"))))
dist = os.path.join(root, "packages", "claude-ai-skills", "dist")
names = {name[:-4] for name in os.listdir(dist) if name.endswith(".zip")}
if names != expected:
    raise SystemExit(f"ZIP names {sorted(names)} != {sorted(expected)}")
for skill in expected:
    with zipfile.ZipFile(os.path.join(dist, skill + ".zip")) as archive:
        actual = {name: archive.read(name) for name in archive.namelist() if not name.endswith("/")}
    source = os.path.join(root, "skills", skill)
    wanted = {}
    for base, _, files in os.walk(source):
        for name in files:
            path = os.path.join(base, name)
            wanted[os.path.relpath(path, source)] = open(path, "rb").read()
    if actual != wanted:
        raise SystemExit(f"ZIP {skill} bytes differ from canonical source")
PYZIP
ok "exact ZIP names and bytes equal the shipped skill sources"
rm -rf "$ziproot/skills/aweb-identity"
if (cd "$ziproot/packages/claude-ai-skills" && ./build-zips.sh >/dev/null 2>&1); then
  fail "ZIP build accepted a missing canonical skill source"
fi
ok "ZIP build refuses a missing canonical skill source"
mkdir -p "$ziproot/skills/aweb-identity/references"
printf '%s\n' aweb-identity > "$ziproot/skills/aweb-identity/SKILL.md"
printf '%s\n' aweb-identity-ref > "$ziproot/skills/aweb-identity/references/ref.md"
(cd "$ziproot/packages/claude-ai-skills" && ./build-zips.sh >/dev/null)

node --test "$ROOT/scripts/test-skill-packaging.mjs"
ok "shipping-list consumers and exact ZIP name mutations"

printf 'SELFTEST OK: %d assertions\n' "$PASS"

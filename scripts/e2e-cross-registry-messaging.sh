#!/usr/bin/env bash
# Disposable two-AWID/two-aweb CLI mail+chat journey for foreign-domain discovery.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$ROOT/scripts/journey-network.sh"
PROJECT="${AWEB_CROSS_REGISTRY_PROJECT:-aweb-cross-reg-$RANDOM-$$}"
CLI_IMAGE="$PROJECT-cli:journey"
BIND_ROOT="${AWEB_DOCKER_BIND_ROOT:-${TMPDIR:-/tmp}}"
[[ "$BIND_ROOT" = /* && -d "$BIND_ROOT" ]] || { echo "AWEB_DOCKER_BIND_ROOT must be an existing absolute directory" >&2; exit 2; }
RUNTIME="$(mktemp -d "$BIND_ROOT/aweb-cross-reg.XXXXXX")"
COMPOSE_FILE="$RUNTIME/docker-compose.yml"
DNS_DIR="$RUNTIME/dns"
WORK_DIR="$RUNTIME/work"
AWID_A_PORT="${AWEB_CROSS_REGISTRY_AWID_A_PORT:-18510}"
AWID_B_PORT="${AWEB_CROSS_REGISTRY_AWID_B_PORT:-18520}"
AWEB_A_PORT="${AWEB_CROSS_REGISTRY_AWEB_A_PORT:-18530}"
AWEB_B_PORT="${AWEB_CROSS_REGISTRY_AWEB_B_PORT:-18540}"
PUBLISHED_HOST="${AWEB_DOCKER_PUBLISHED_HOST:-127.0.0.1}"
AWID_A_URL="$(journey_url "$PROJECT" awid-a 8010 "http://$PUBLISHED_HOST:$AWID_A_PORT")"
AWID_B_URL="$(journey_url "$PROJECT" awid-b 8010 "http://$PUBLISHED_HOST:$AWID_B_PORT")"
AWEB_A_URL="$(journey_url "$PROJECT" aweb-a 8000 "http://$PUBLISHED_HOST:$AWEB_A_PORT")"
AWEB_B_URL="$(journey_url "$PROJECT" aweb-b 8000 "http://$PUBLISHED_HOST:$AWEB_B_PORT")"
mkdir -p "$DNS_DIR" "$WORK_DIR/home" "$WORK_DIR/alice" "$WORK_DIR/bob" "$WORK_DIR/wrong-controller"
# CoreDNS runs as nonroot; only its public DNS mounts cross the UID boundary.
chmod 0755 "$DNS_DIR"

compose() {
  docker compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"
}

cleanup() {
  local status=$?
  if [[ $status -ne 0 && -f "$COMPOSE_FILE" ]]; then
    compose logs --tail 120 --no-color federation-dns awid-a awid-b aweb-a aweb-b >&2 || true
  fi
  if [[ "${AWEB_CROSS_REGISTRY_KEEP:-0}" == "1" ]]; then
    echo "Keeping $PROJECT at $RUNTIME" >&2
    return "$status"
  fi
  if [[ -f "$COMPOSE_FILE" ]]; then
    compose down -v --rmi local --remove-orphans >/dev/null 2>&1 || status=1
    # Compose's local-image cleanup leaves explicitly tagged images behind.
    if docker image inspect "$CLI_IMAGE" >/dev/null 2>&1; then
      docker image rm "$CLI_IMAGE" >/dev/null 2>&1 || status=1
    fi
    for kind in container volume network image; do
      case "$kind" in
        container) leftovers="$(docker ps -aq --filter label=com.docker.compose.project="$PROJECT")" ;;
        volume) leftovers="$(docker volume ls -q --filter label=com.docker.compose.project="$PROJECT")" ;;
        network) leftovers="$(docker network ls -q --filter label=com.docker.compose.project="$PROJECT")" ;;
        image) leftovers="$(docker images -q --filter label=com.docker.compose.project="$PROJECT")" ;;
      esac
      if [[ -n "$leftovers" ]]; then
        echo "teardown left $kind resources for $PROJECT" >&2
        status=1
      fi
    done
  fi
  rm -rf "$RUNTIME"
  exit "$status"
}
trap cleanup EXIT

[[ "$PROJECT" =~ ^aweb-cross-reg-[a-zA-Z0-9_-]+$ ]] || { echo "invalid Compose project: $PROJECT" >&2; exit 2; }
# The B10 continuation runs inside the CSR producer's requester session.
if [[ "${AWEB_B10_CONTINUATION:-0}" == 1 && "${AWEB_CROSS_REGISTRY_CSR:-1}" != 1 ]]; then
  echo "AWEB_B10_CONTINUATION=1 needs the CSR producer (AWEB_CROSS_REGISTRY_CSR=1)" >&2
  exit 2
fi
# With B10, the aweb in the CLI image names the commit it was built from: an
# admitted AWEB_SOURCE_SHA, or else this checkout's HEAD.
AWEB_SOURCE_SHA="${AWEB_SOURCE_SHA:-}"
if [[ "${AWEB_B10_CONTINUATION:-0}" == 1 && -z "$AWEB_SOURCE_SHA" ]]; then
  AWEB_SOURCE_SHA="$(git -C "$ROOT" rev-parse HEAD)" || { echo "AWEB_B10_CONTINUATION=1 needs AWEB_SOURCE_SHA or a git checkout" >&2; exit 2; }
fi
case "$PUBLISHED_HOST" in
  127.0.0.1|aweb-docker.test) ;;
  *) echo "unsupported AWEB_DOCKER_PUBLISHED_HOST: $PUBLISHED_HOST" >&2; exit 2 ;;
esac
for port in "$AWID_A_PORT" "$AWID_B_PORT" "$AWEB_A_PORT" "$AWEB_B_PORT"; do
  [[ "$port" =~ ^[0-9]+$ ]] && (( port >= 1024 && port <= 65535 )) || { echo "invalid host port: $port" >&2; exit 2; }
done
[[ "$(printf '%s\n' "$AWID_A_PORT" "$AWID_B_PORT" "$AWEB_A_PORT" "$AWEB_B_PORT" | sort -u | wc -l | tr -d ' ')" == "4" ]] \
  || { echo "cross-registry host ports must be distinct" >&2; exit 2; }

wait_health() {
  local label="$1" url="$2" service="$3"
  for _ in $(seq 1 90); do
    if curl -fsS "$url/health" >/dev/null 2>&1; then
      return
    fi
    sleep 2
  done
  compose logs --tail 80 --no-color "$service" >&2 || true
  echo "$label did not become healthy" >&2
  return 1
}

json_field() {
  local field="$1"
  python3 -c '
import json,sys
text=sys.stdin.read(); start=text.find("{")
if start < 0: raise SystemExit("missing JSON object")
value=json.loads(text[start:])
for part in sys.argv[1].split("."):
    value=value.get(part, "") if isinstance(value, dict) else ""
print(value if value is not None else "")
' "$field"
}

# The expected condition comes from the inviter's independently checked who,
# not from the invite itself. Missing and explicit-null fields are distinct.
assert_invite_human() {
  python3 -c '
import json,sys
raw=sys.stdin.read(); start=raw.find("{")
assert start >= 0, "missing invite JSON"
value=json.loads(raw[start:]); expected=sys.argv[1] or None
assert "for_human" in value, "missing invite condition"
assert value["for_human"] == expected, (value["for_human"], expected)
' "$1"
}

file_snapshot() {
  local identity="$1"
  shift
  python3 - "$WORK_DIR/$identity/.aw" "$@" <<'PYSNAPSHOT'
import hashlib,json,sys
from pathlib import Path
root=Path(sys.argv[1])
print(json.dumps({name: hashlib.sha256((root/name).read_bytes()).hexdigest()
                  if (root/name).exists() else None for name in sys.argv[2:]}, sort_keys=True))
PYSNAPSHOT
}

run_cli() {
  local identity="$1"
  shift
  compose run --rm -T --no-deps -w "/work/$identity" cli "$@"
}

# who_json prints the identity's verified `aw who` result in a stable form,
# so later observations compare byte for byte.
who_json() {
  run_cli "$1" who --json | python3 -c '
import json,sys
text=sys.stdin.read(); start=text.find("{")
if start < 0: raise SystemExit("missing JSON object")
value=json.loads(text[start:])
assert value["identity_valid"] is True and value["reason"] == "verified", value
print(json.dumps(value, sort_keys=True))
'
}

# Check the complete public who result, including the exact ordered chain.
assert_received_who() {
  local identity="$1" expected="$2"
  shift 2
  run_cli "$identity" who "$@" --json | python3 -c '
import json,sys
raw=sys.stdin.read(); result=json.loads(raw[raw.find("{"):])
assert result == json.loads(sys.argv[1]), result
' "$expected"
}

verify_ts_received() {
  local messages="$1" human="$2" message_id="$3"
  printf '%s' "$messages" | python3 -c '
import json,sys
value=json.load(sys.stdin)
rows=[m for m in value["messages"] if m["message_id"]==sys.argv[2]]
assert len(rows)==1, rows
print(json.dumps({"messages":rows,"human_id":sys.argv[1] or None}))
' "$human" "$message_id" | compose run --rm -T --no-deps --entrypoint node cli /journey/scripts/cross-registry-inbound-verifier.mjs
}

assert_inbox_message() {
  local json="$1" subject="$2" body="$3"
  printf '%s' "$json" | python3 -c '
import json,sys
subject,body=sys.argv[1:]
data=json.load(sys.stdin)
assert any(item.get("subject")==subject and item.get("body")==body for item in data.get("messages", [])), data
' "$subject" "$body"
}

assert_chat_message() {
  local json="$1" body="$2"
  printf '%s' "$json" | python3 -c '
import json,sys
body=sys.argv[1]; data=json.load(sys.stdin)
items=data.get("messages") or data.get("sessions") or []
assert any(item.get("body")==body for item in items), data
' "$body"
}

cat > "$DNS_DIR/Corefile" <<'EOF'
example.com:53 {
  errors
  file /zones/example.com.zone example.com { reload 1s }
}
example.net:53 {
  errors
  file /zones/example.net.zone example.net { reload 1s }
}
.:53 {
  errors
  forward . 127.0.0.11
}
EOF
cat > "$DNS_DIR/example.com.zone" <<'EOF'
$ORIGIN example.com.
$TTL 1
@ IN SOA ns.example.com. hostmaster.example.com. (1 1 1 1 1)
@ IN NS ns.example.com.
ns IN A 127.0.0.1
EOF
cat > "$DNS_DIR/example.net.zone" <<'EOF'
$ORIGIN example.net.
$TTL 1
@ IN SOA ns.example.net. hostmaster.example.net. (1 1 1 1 1)
@ IN NS ns.example.net.
ns IN A 127.0.0.1
EOF
chmod 0644 "$DNS_DIR/Corefile" "$DNS_DIR/example.com.zone" "$DNS_DIR/example.net.zone"

cat > "$COMPOSE_FILE" <<EOF
services:
  federation-dns:
    image: coredns/coredns:1.11.3
    command: ["-conf", "/Corefile"]
    volumes:
      - "$DNS_DIR/Corefile:/Corefile:ro"
      - "$DNS_DIR:/zones:ro"
  postgres-a:
    image: postgres:16-alpine
    environment: {POSTGRES_USER: aweb, POSTGRES_PASSWORD: disposable, POSTGRES_DB: aweb}
    healthcheck: {test: ["CMD-SHELL", "pg_isready -U aweb -d aweb"], interval: 2s, timeout: 2s, retries: 45}
  postgres-b:
    image: postgres:16-alpine
    environment: {POSTGRES_USER: aweb, POSTGRES_PASSWORD: disposable, POSTGRES_DB: aweb}
    healthcheck: {test: ["CMD-SHELL", "pg_isready -U aweb -d aweb"], interval: 2s, timeout: 2s, retries: 45}
  redis-a:
    image: redis:7-alpine
    healthcheck: {test: ["CMD", "redis-cli", "ping"], interval: 2s, timeout: 2s, retries: 45}
  redis-b:
    image: redis:7-alpine
    healthcheck: {test: ["CMD", "redis-cli", "ping"], interval: 2s, timeout: 2s, retries: 45}
  awid-a:
    build: {context: "$ROOT", dockerfile: awid/Dockerfile}
    ports: ["$AWID_A_PORT:8010"]
    environment:
      AWID_DATABASE_URL: postgresql://aweb:disposable@postgres-a:5432/aweb
      AWID_REDIS_URL: redis://redis-a:6379/0
      AWID_DB_SCHEMA: awid
      AWID_HOST: 0.0.0.0
      AWID_PORT: 8010
      AWID_PUBLIC_ORIGINS: http://awid-a:8010
      AWID_RATE_LIMIT_DISABLED: "1"
      AWID_SERVICE_TOKEN: cross-registry-messaging-service-token-32-bytes
      AWID_ALLOW_INSECURE_DELIVERY_ORIGIN: "1"
      APP_ENV: development
    # FEDERATION_DNS_AWID_A
    depends_on:
      postgres-a: {condition: service_healthy}
      redis-a: {condition: service_healthy}
  awid-b:
    build: {context: "$ROOT", dockerfile: awid/Dockerfile}
    ports: ["$AWID_B_PORT:8010"]
    environment:
      AWID_DATABASE_URL: postgresql://aweb:disposable@postgres-b:5432/aweb
      AWID_REDIS_URL: redis://redis-b:6379/0
      AWID_DB_SCHEMA: awid
      AWID_HOST: 0.0.0.0
      AWID_PORT: 8010
      AWID_PUBLIC_ORIGINS: http://awid-b:8010
      AWID_RATE_LIMIT_DISABLED: "1"
      AWID_SERVICE_TOKEN: cross-registry-messaging-service-token-32-bytes
      AWID_ALLOW_INSECURE_DELIVERY_ORIGIN: "1"
      APP_ENV: development
    # FEDERATION_DNS_AWID_B
    depends_on:
      postgres-b: {condition: service_healthy}
      redis-b: {condition: service_healthy}
  aweb-a:
    build: {context: "$ROOT", dockerfile: server/Dockerfile}
    ports: ["$AWEB_A_PORT:8000"]
    environment:
      AWEB_DATABASE_URL: postgresql://aweb:disposable@postgres-a:5432/aweb
      AWEB_REDIS_URL: redis://redis-a:6379/1
      AWID_REGISTRY_URL: http://awid-a:8010
      AWID_SERVICE_TOKEN: cross-registry-messaging-service-token-32-bytes
      AWEB_PUBLIC_ORIGIN: http://aweb-a:8000
      AWEB_HOST: 0.0.0.0
      AWEB_PORT: 8000
      AWEB_FEDERATION_TEST: "1"
      APP_ENV: development
    # FEDERATION_DNS_A
    depends_on:
      postgres-a: {condition: service_healthy}
      redis-a: {condition: service_healthy}
      awid-a: {condition: service_started}
      federation-dns: {condition: service_started}
  aweb-b:
    build: {context: "$ROOT", dockerfile: server/Dockerfile}
    ports: ["$AWEB_B_PORT:8000"]
    environment:
      AWEB_DATABASE_URL: postgresql://aweb:disposable@postgres-b:5432/aweb
      AWEB_REDIS_URL: redis://redis-b:6379/1
      AWID_REGISTRY_URL: http://awid-b:8010
      AWID_SERVICE_TOKEN: cross-registry-messaging-service-token-32-bytes
      AWEB_PUBLIC_ORIGIN: http://aweb-b:8000
      AWEB_HOST: 0.0.0.0
      AWEB_PORT: 8000
      AWEB_FEDERATION_TEST: "1"
      APP_ENV: development
    # FEDERATION_DNS_B
    depends_on:
      postgres-b: {condition: service_healthy}
      redis-b: {condition: service_healthy}
      awid-b: {condition: service_started}
      federation-dns: {condition: service_started}
  cli:
    image: "$CLI_IMAGE"
    build:
      context: "$ROOT"
      dockerfile: scripts/federation-cli.Dockerfile
      args:
        FIXTURE_UID: "$(id -u)"
        FIXTURE_GID: "$(id -g)"
        AWEB_SOURCE_SHA: "$AWEB_SOURCE_SHA"
    # HOME persists across CLI invocations; its writer must also be its remover.
    user: "$(id -u):$(id -g)"
    # GNOME Keyring locks its memory and drops this capability after startup.
    cap_add: [IPC_LOCK]
    environment:
      HOME: /work/home
      # Isolated development: the CLI reaches awid-a and awid-b, single-label
      # http registries no AWID_REGISTRY_URL names, as the servers do.
      APP_ENV: development
      AWEB_FEDERATION_TEST: "1"
      AWEB_CROSS_REGISTRY_CSR: "${AWEB_CROSS_REGISTRY_CSR:-1}"
      AWEB_B10_CONTINUATION: "${AWEB_B10_CONTINUATION:-0}"
    volumes:
      - "$WORK_DIR:/work"
    # FEDERATION_DNS_CLI
volumes:
  postgres-a-data:
  postgres-b-data:
EOF

compose down -v --remove-orphans >/dev/null 2>&1 || true
compose build awid-a awid-b aweb-a aweb-b cli
if ! CLI_IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$CLI_IMAGE")" || [[ -z "$CLI_IMAGE_ID" ]]; then
  echo "CLI build did not produce the expected image: $CLI_IMAGE" >&2
  exit 1
fi
compose up -d federation-dns postgres-a postgres-b redis-a redis-b
DNS_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(compose ps -q federation-dns)")"
[[ -n "$DNS_IP" ]]
python3 - "$COMPOSE_FILE" "$DNS_IP" <<'PY'
from pathlib import Path
import ipaddress,sys
path=Path(sys.argv[1]); ip=str(ipaddress.ip_address(sys.argv[2])); text=path.read_text()
for marker in ("A", "B", "CLI", "AWID_A", "AWID_B"):
    source=f"    # FEDERATION_DNS_{marker}\n"
    assert text.count(source)==1, source
    text=text.replace(source, f'    dns:\n      - "{ip}"\n')
path.write_text(text)
PY
compose up -d awid-a awid-b
wait_health awid-a "$AWID_A_URL" awid-a
wait_health awid-b "$AWID_B_URL" awid-b
compose up -d aweb-a aweb-b
wait_health aweb-a "$AWEB_A_URL" aweb-a
wait_health aweb-b "$AWEB_B_URL" aweb-b

echo "Preparing DNS controllers without creating identities"
alice_controller="$(run_cli alice id namespace prepare-controller --domain alpha.example.com --registry http://awid-a:8010 --json)"
bob_controller="$(run_cli bob id namespace prepare-controller --domain beta.example.net --registry http://awid-b:8010 --json)"
ALICE_CONTROLLER="$(printf '%s' "$alice_controller" | json_field controller_did)"
BOB_CONTROLLER="$(printf '%s' "$bob_controller" | json_field controller_did)"
[[ -n "$ALICE_CONTROLLER" && -n "$BOB_CONTROLLER" && "$ALICE_CONTROLLER" != "$BOB_CONTROLLER" ]]
# A namespace registered before ID-tree epochs existed, for aw id namespace
# reaffirm against the real AWID handler.
legacy_controller="$(run_cli alice id namespace prepare-controller --domain legacy.example.com --registry http://awid-a:8010 --json)"
LEGACY_CONTROLLER="$(printf '%s' "$legacy_controller" | json_field controller_did)"
[[ -n "$LEGACY_CONTROLLER" && "$LEGACY_CONTROLLER" != "$ALICE_CONTROLLER" ]]

# Both products consume these exact-domain records from the same authority.
DNS_SERIAL=1
publish_dns() {
  local alpha_controller="$1" beta_controller="$2"
  DNS_SERIAL=$((DNS_SERIAL + 1))
  cat > "$DNS_DIR/example.com.zone.tmp" <<EOF
\$ORIGIN example.com.
\$TTL 1
@ IN SOA ns.example.com. hostmaster.example.com. ($DNS_SERIAL 1 1 1 1)
@ IN NS ns.example.com.
ns IN A 127.0.0.1
_awid IN TXT "awid=v1; controller=$ALICE_CONTROLLER; registry=http://awid-a:8010;"
_awid.alpha IN TXT "awid=v1; controller=$alpha_controller; registry=http://awid-a:8010;"
_awid.legacy IN TXT "awid=v1; controller=$LEGACY_CONTROLLER; registry=http://awid-a:8010;"
EOF
  cat > "$DNS_DIR/example.net.zone.tmp" <<EOF
\$ORIGIN example.net.
\$TTL 1
@ IN SOA ns.example.net. hostmaster.example.net. ($DNS_SERIAL 1 1 1 1)
@ IN NS ns.example.net.
ns IN A 127.0.0.1
_awid IN TXT "awid=v1; controller=$BOB_CONTROLLER; registry=http://awid-b:8010;"
_awid.beta IN TXT "awid=v1; controller=$beta_controller; registry=http://awid-b:8010;"
EOF
  # mv replaces the inode, so set the new public mode before publishing it.
  chmod 0644 "$DNS_DIR/example.com.zone.tmp" "$DNS_DIR/example.net.zone.tmp"
  mv "$DNS_DIR/example.com.zone.tmp" "$DNS_DIR/example.com.zone"
  mv "$DNS_DIR/example.net.zone.tmp" "$DNS_DIR/example.net.zone"
}

# The namespace remains absent when the real AWID resolver sees a different key.
# Poll on the product's 403, so CoreDNS file reload speed is not a test input.
publish_dns "$BOB_CONTROLLER" "$BOB_CONTROLLER"
# The zone starts with no _awid records, where creation is not a refusal case.
# Wait until the CLI's own lookup sees the other key before asking AWID.
dns_published=0
for _ in $(seq 1 30); do
  if ! seen="$(run_cli alice id namespace check-txt --domain alpha.example.com --json 2>&1)" \
    && [[ "$seen" == *"DNS controller $BOB_CONTROLLER does not match local controller $ALICE_CONTROLLER"* ]]; then
    dns_published=1; break
  fi
  sleep 1
done
[[ "$dns_published" == 1 ]] || { printf '%s\n' "$seen" >&2; exit 1; }
awid_refused=0
# Keep the probe's creation attempt in a different home from Alice's journey.
for _ in $(seq 1 30); do
  if refused="$(run_cli wrong-controller id create --name alice --domain alpha.example.com --registry http://awid-a:8010 --json 2>&1)"; then
    echo "AWID accepted a namespace whose DNS controller is another key" >&2
    exit 1
  fi
  if [[ "$refused" == *"Signing key does not match DNS controller"* ]]; then awid_refused=1; break; fi
  sleep 1
done
[[ "$awid_refused" == 1 ]] || { printf '%s\n' "$refused" >&2; exit 1; }
[[ "$(curl -sS -o /dev/null -w '%{http_code}' "$AWID_A_URL/v1/namespaces/alpha.example.com")" == 404 ]]
if run_cli alice id namespace check-txt --domain alpha.example.com --json > "$RUNTIME/cli-wrong-controller.json" 2>&1; then
  echo "CLI accepted a DNS controller that differs from its prepared key" >&2
  exit 1
fi
[[ "$(cat "$RUNTIME/cli-wrong-controller.json")" == *"DNS controller $BOB_CONTROLLER does not match local controller $ALICE_CONTROLLER"* ]] \
  || { cat "$RUNTIME/cli-wrong-controller.json" >&2; exit 1; }

publish_dns "$ALICE_CONTROLLER" "$BOB_CONTROLLER"
for identity in alice bob; do
  if [[ "$identity" == alice ]]; then domain=alpha.example.com; expected_controller="$ALICE_CONTROLLER";
  else domain=beta.example.net; expected_controller="$BOB_CONTROLLER"; fi
  matched=0
  for _ in $(seq 1 30); do
    if checked="$(run_cli "$identity" id namespace check-txt --domain "$domain" --json 2>/dev/null)"; then
      [[ "$(printf '%s' "$checked" | json_field status)" == matched ]]
      [[ "$(printf '%s' "$checked" | json_field dns_controller)" == "$expected_controller" ]]
      matched=1
      break
    fi
    sleep 1
  done
  [[ "$matched" == 1 ]] || { echo "CLI never verified exact DNS for $domain" >&2; exit 1; }
done

echo "Reaffirming a namespace registered before ID-tree epochs"
# A pre-epoch row: the stored controller with no epoch history, as AWID kept
# namespaces before 0.5.35. The real handler answers its status with 503
# evidence_unavailable until reaffirmation opens epoch 1.
legacy_epochs() {
  compose exec -T postgres-a psql -U aweb -d aweb -Atc "SELECT count(*) FROM awid.id_namespace_epochs WHERE domain = 'legacy.example.com'"
}
compose exec -T postgres-a psql -U aweb -d aweb -v ON_ERROR_STOP=1 -c \
  "INSERT INTO awid.dns_namespaces (domain, controller_did, verification_status, last_verified_at) VALUES ('legacy.example.com', '$LEGACY_CONTROLLER', 'verified', NOW())" >/dev/null
[[ "$(legacy_epochs)" == 0 ]]
reaffirmed="$(run_cli alice id namespace reaffirm --domain legacy.example.com --json)"
[[ "$(printf '%s' "$reaffirmed" | json_field status)" == opened ]] || { echo "$reaffirmed" >&2; exit 1; }
python3 - "$reaffirmed" "$LEGACY_CONTROLLER" <<'PYCHECK'
import json, sys
text, controller = sys.argv[1], sys.argv[2]
epoch = json.loads(text[text.find("{"):])["epoch"]
assert epoch["seq"] == 1 and epoch["did_key"] == controller and epoch["continuity"] == "replaced", epoch
PYCHECK
[[ "$(legacy_epochs)" == 1 ]]
# A second run finds the open epoch and writes nothing.
again="$(run_cli alice id namespace reaffirm --domain legacy.example.com --json)"
[[ "$(printf '%s' "$again" | json_field status)" == already_enrolled ]] || { echo "$again" >&2; exit 1; }
[[ "$(legacy_epochs)" == 1 ]]
echo "PASS: aw id namespace reaffirm opens epoch 1 for a pre-epoch namespace on the real AWID handler, and a second run writes nothing"

echo "Creating human and agent chains through real DNS, Secret Service and PTY"
compose run --rm -T --no-deps --entrypoint dbus-run-session cli -- \
  python3 /usr/local/bin/cross-registry-human-journey.py &
human_job=$!
requester_job=""
if [[ "${AWEB_CROSS_REGISTRY_CSR:-1}" == 1 ]]; then
  mkdir -p "$WORK_DIR/csr" "$WORK_DIR/requester-home"
  compose run --rm -T --no-deps -e HOME=/work/requester-home --entrypoint dbus-run-session cli -- \
    python3 /usr/local/bin/cross-registry-human-journey.py --csr-requester &
  requester_job=$!
fi
# The PTY driver signals actual progress. Service changes happen only here,
# against this journey's own Compose project, with no Docker socket in CLI.
for _ in $(seq 1 600); do
  if [[ -f "$WORK_DIR/stop-awid-request" && ! -f "$WORK_DIR/stop-awid-complete" ]]; then
    compose stop awid-a
    touch "$WORK_DIR/stop-awid-complete"
  fi
  if [[ -f "$WORK_DIR/start-awid-request" && ! -f "$WORK_DIR/start-awid-complete" ]]; then
    compose start awid-a
    wait_health awid-a "$AWID_A_URL" awid-a
    touch "$WORK_DIR/start-awid-complete"
  fi
  if [[ -f "$WORK_DIR/register-delegated-child-request" && ! -f "$WORK_DIR/register-delegated-child-complete" ]]; then
    compose cp "$ROOT/scripts/cross-registry-delegated-namespace.py" awid-a:/tmp/cross-registry-delegated-namespace.py
    compose cp "$WORK_DIR/home/.awid/controllers/alpha.example.com.key" awid-a:/tmp/journey-parent-controller.key
    compose cp "$WORK_DIR/home/.awid/controllers/delegated.alpha.example.com.key" awid-a:/tmp/journey-child-controller.key
    compose exec -T --user root awid-a python /tmp/cross-registry-delegated-namespace.py
    compose exec -T --user root awid-a rm /tmp/journey-parent-controller.key /tmp/journey-child-controller.key
    touch "$WORK_DIR/register-delegated-child-complete"
  fi
  if ! kill -0 "$human_job" 2>/dev/null; then break; fi
  sleep 1
done
if kill -0 "$human_job" 2>/dev/null; then
  kill "$human_job"
  wait "$human_job" || true
  echo "human constructor journey timed out" >&2
  exit 1
fi
wait "$human_job"
if [[ -n "$requester_job" ]]; then wait "$requester_job"; fi
# The B10 continuation's result is public-only. It is validated here against
# the source commit and an independent digest of the image's aweb, then only
# its listed fields leave the run as one stdout line, and the runtime is
# removed as usual.
if [[ "${AWEB_B10_CONTINUATION:-0}" == 1 ]]; then
  [[ -n "$requester_job" ]] || { echo "the B10 continuation's CSR requester did not run" >&2; exit 1; }
  aweb_digest="$(compose run --rm -T --no-deps --entrypoint sha256sum cli /usr/local/bin/aweb | cut -d' ' -f1)"
  b10_result="$(python3 - "$WORK_DIR/csr/b10-continuation.json" "$AWEB_SOURCE_SHA" "$aweb_digest" <<'PY'
import json, re, sys

path, source, digest = sys.argv[1:4]


def fail(message):
    raise SystemExit("B10 result: " + message)


def field(obj, name, kind):
    if not isinstance(obj, dict) or not isinstance(obj.get(name), kind):
        fail("missing or malformed field " + name)
    return obj[name]


try:
    with open(path) as f:
        text = f.read()
    result, end = json.JSONDecoder().raw_decode(text)
except (OSError, ValueError):
    fail("not one readable JSON document")
if text[end:].strip():
    fail("trailing input after the result")
person, machine, seat = (field(result, n, str) for n in ("person", "machine", "seat"))
domain, registry = field(result, "domain", str), field(result, "registry", str)
if not (person.startswith("did:aw:") and machine.startswith("did:aw:") and seat.startswith("did:key:")):
    fail("person, machine or seat is not the expected kind of ID")
public = dict(person=person, domain=domain, registry=registry, machine=machine, seat=seat)
expected = dict(
    machine_who=[(person, "human"), (machine, "agent")],
    seat_who=[(person, "human"), (machine, "agent"), (seat, "agent")],
)
for name, links in expected.items():
    who = field(result, name, dict)
    if field(who, "identity_valid", bool) is not True:
        fail(name + ".identity_valid is not true")
    checks = dict(outcome="nearest_human", human_id=person, reason="verified", kind="agent", id=links[-1][0], domain=domain)
    for key, value in checks.items():
        if field(who, key, str) != value:
            fail(name + "." + key + " is not the expected value")
    chain = field(who, "chain", list)
    if [(field(link, "id", str), field(link, "kind", str)) for link in chain] != links:
        fail(name + ".chain is not the expected links")
    public[name] = dict(checks, identity_valid=True, chain=[dict(id=i, kind=k) for i, k in links])
aweb = field(result, "aweb", dict)
if field(field(aweb, "version", dict), "commit", str) != source:
    fail("aweb.version.commit is not the source commit")
if not re.fullmatch(r"[0-9a-f]{64}", digest) or field(aweb, "sha256", str) != digest:
    fail("aweb.sha256 is not the image's aweb")
public["aweb"] = dict(commit=source, sha256=digest)
print(json.dumps(public, separators=(",", ":"), sort_keys=True))
PY
)" || { echo "the B10 continuation's result is missing or invalid" >&2; exit 1; }
  printf 'B10-CONTINUATION-RESULT %s\n' "$b10_result"
  # The focused B10 run ends here: the journey ran only its namespace and root
  # setup and the CSR producer, so the later checks of the full journey do not
  # apply. The EXIT trap tears down and checks for leftovers as usual.
  exit 0
fi
alice_create="$(cat "$WORK_DIR/alice-create.json")"
bob_create="$(cat "$WORK_DIR/bob-create.json")"
ALICE_DID_AW="$(printf '%s' "$alice_create" | json_field did_aw)"
BOB_DID_AW="$(printf '%s' "$bob_create" | json_field did_aw)"
compose run --rm -T --no-deps --entrypoint id-tree-verifier cli
compose cp "$ROOT/scripts/cross-registry-python-verifier.py" awid-b:/tmp/cross-registry-python-verifier.py
# docker cp preserves host modes but the verifier runs as the registry UID.
compose exec -T --user root awid-b chmod 0644 /tmp/cross-registry-python-verifier.py
compose exec -T awid-b python /tmp/cross-registry-python-verifier.py < "$WORK_DIR/journey-public.json"
# Membership and connection are not ancestry: joining a team, connecting to
# aweb and later leaving the team keep each identity and its exact chain.
ALICE_WHO="$(who_json alice)"
ALICE_HUMAN="$(printf '%s' "$ALICE_WHO" | json_field human_id)"
[[ -n "$ALICE_HUMAN" ]]
BOB_WHO="$(who_json bob)"
[[ "$(printf '%s' "$ALICE_WHO" | json_field outcome)" == nearest_human && "$(printf '%s' "$ALICE_WHO" | json_field id)" == "$ALICE_DID_AW" ]]
[[ "$(printf '%s' "$BOB_WHO" | json_field outcome)" == no_human && "$(printf '%s' "$BOB_WHO" | json_field id)" == "$BOB_DID_AW" ]]
run_cli alice id team create --name alpha --namespace alpha.example.com --registry http://awid-a:8010 --json >/dev/null
alice_invite="$(run_cli alice id team invite --team alpha --namespace alpha.example.com --member-global --json)"
printf '%s' "$alice_invite" | assert_invite_human "$ALICE_HUMAN"
run_cli alice id team accept-invite "$(printf '%s' "$alice_invite" | json_field token)" --name alice --global --json >/dev/null
[[ "$(who_json alice)" == "$ALICE_WHO" ]]
run_cli alice init --url http://aweb-a:8000 --name alice --do-not-touch-agents-md >/dev/null
[[ "$(who_json alice)" == "$ALICE_WHO" ]]

run_cli bob id team create --name beta --namespace beta.example.net --registry http://awid-b:8010 --json >/dev/null
bob_invite="$(run_cli bob id team invite --team beta --namespace beta.example.net --member-global --json)"
printf '%s' "$bob_invite" | assert_invite_human ""
run_cli bob id team accept-invite "$(printf '%s' "$bob_invite" | json_field token)" --name bob --global --json >/dev/null
[[ "$(who_json bob)" == "$BOB_WHO" ]]
run_cli bob init --url http://aweb-b:8000 --name bob --do-not-touch-agents-md >/dev/null
[[ "$(who_json bob)" == "$BOB_WHO" ]]
echo "PASS: team join and aweb connection keep each identity's exact aw who chain"

[[ -n "$ALICE_DID_AW" && -n "$BOB_DID_AW" && -n "$ALICE_CONTROLLER" && -n "$BOB_CONTROLLER" ]]
# Control: each home registry lacks the foreign address.
[[ "$(curl -sS -o /dev/null -w '%{http_code}' "$AWID_A_URL/v1/namespaces/beta.example.net/addresses/bob")" == "404" ]]
[[ "$(curl -sS -o /dev/null -w '%{http_code}' "$AWID_B_URL/v1/namespaces/alpha.example.com/addresses/alice")" == "404" ]]
[[ "$(curl -sS -o /dev/null -w '%{http_code}' "$AWID_A_URL/v1/namespaces/alpha.example.com/addresses/alice")" == "200" ]]
[[ "$(curl -sS -o /dev/null -w '%{http_code}' "$AWID_B_URL/v1/namespaces/beta.example.net/addresses/bob")" == "200" ]]

run_cli alice id namespace set-delivery-origin --namespace alpha.example.com --origin http://aweb-a:8000 --json >/dev/null
run_cli bob id namespace set-delivery-origin --namespace beta.example.net --origin http://aweb-b:8000 --json >/dev/null

echo "Proving CLI mail delivery across two registries"
mail_out="$(run_cli alice mail send --plaintext --to-address beta.example.net/bob --subject 'two registry mail' --body 'alice to bob' --json)"
CONVERSATION_ID="$(printf '%s' "$mail_out" | json_field conversation_id)"
[[ -n "$(printf '%s' "$mail_out" | json_field message_id)" && -n "$CONVERSATION_ID" ]]
bob_inbox="$(run_cli bob mail inbox --show-all --json)"
assert_inbox_message "$bob_inbox" "two registry mail" "alice to bob"
MAIL_ID="$(printf '%s' "$mail_out" | json_field message_id)"
assert_received_who bob "$ALICE_WHO" alpha.example.com/alice
assert_received_who bob "$ALICE_WHO" "$ALICE_DID_AW"
assert_received_who bob "$ALICE_WHO" --message-id "$MAIL_ID"
verify_ts_received "$bob_inbox" "$ALICE_HUMAN" "$MAIL_ID"
echo "PASS: received mail exposes the sender's verified human in Go who and the TS reader"

run_cli bob mail send --plaintext --conversation-id "$CONVERSATION_ID" --body "bob to alice" --json >/dev/null
alice_inbox="$(run_cli alice mail inbox --show-all --json)"
# A continuation keeps the thread's title; the reply itself carries no subject.
assert_inbox_message "$alice_inbox" "" "bob to alice"

echo "Proving CLI chat delivery across two registries"
chat_out="$(run_cli alice chat send-and-leave --plaintext beta.example.net/bob "two registry chat" --json)"
bob_chat="$(run_cli bob chat history alpha.example.com/alice --json)"
assert_chat_message "$bob_chat" "two registry chat"
CHAT_SESSION="$(printf '%s' "$chat_out" | json_field session_id)"
CHAT_ID="$(printf '%s' "$chat_out" | json_field message_id)"
assert_received_who bob "$ALICE_WHO" --session-id "$CHAT_SESSION" --message-id "$CHAT_ID"
verify_ts_received "$bob_chat" "$ALICE_HUMAN" "$CHAT_ID"
echo "PASS: received chat exposes the sender's verified human in Go who and the TS reader"

run_cli bob chat send-and-leave --plaintext alpha.example.com/alice "two registry chat reply" --json >/dev/null
alice_chat="$(run_cli alice chat history beta.example.net/bob --json)"
assert_chat_message "$alice_chat" "two registry chat reply"

# The received-sender control needs an unconditioned join: membership must not
# create ancestry. First retain the human-conditioned refusal for this same
# joiner, including its pre-existing journey-local membership.
plain_identity="$(file_snapshot plain identity.yaml signing.key id-chain.json)"
plain_membership="$(file_snapshot plain teams.yaml workspace.yaml)"
conditioned_plain_invite="$(run_cli alice id team invite --team alpha --namespace alpha.example.com --member-global --json)"
printf '%s' "$conditioned_plain_invite" | assert_invite_human "$ALICE_HUMAN"
if refused="$(run_cli plain id team accept-invite "$(printf '%s' "$conditioned_plain_invite" | json_field token)" --name plain --global --json 2>&1)"; then
  echo "human-conditioned invite admitted the chainless sender" >&2
  exit 1
fi
[[ "$refused" == *human_required* ]] || { printf '%s\n' "$refused" >&2; exit 1; }
[[ "$(file_snapshot plain identity.yaml signing.key id-chain.json)" == "$plain_identity" ]]
[[ "$(file_snapshot plain teams.yaml workspace.yaml)" == "$plain_membership" ]]
echo "PASS: a human-conditioned mail-team invite refuses the chainless sender without changing identity or membership"

# This fixture host holds alpha's team key. The already-proven chainless
# identity issues a real invite whose default condition is explicitly null.
plain_invite="$(run_cli plain id team invite --team alpha --namespace alpha.example.com --member-global --json)"
printf '%s' "$plain_invite" | assert_invite_human ""
run_cli plain id team accept-invite "$(printf '%s' "$plain_invite" | json_field token)" --name plain --global --json >/dev/null
[[ "$(file_snapshot plain identity.yaml signing.key id-chain.json)" == "$plain_identity" ]]

run_cli plain init --url http://aweb-a:8000 --name plain --do-not-touch-agents-md >/dev/null
plain_mail="$(run_cli plain mail send --plaintext --to-address beta.example.net/bob --subject 'chainless sender' --body 'no human inferred' --json)"
PLAIN_MAIL_ID="$(printf '%s' "$plain_mail" | json_field message_id)"
run_cli bob who --message-id "$PLAIN_MAIL_ID" --json | python3 -c '
import json,sys
raw=sys.stdin.read(); result=json.loads(raw[raw.find("{"):])
assert result["outcome"]=="unknown" and result["reason"]=="unregistered_identity", result
assert result["human_id"] is None and result["identity_valid"] is None and "chain" not in result, result
'
plain_inbox="$(run_cli bob mail inbox --show-all --json)"
verify_ts_received "$plain_inbox" "" "$PLAIN_MAIL_ID"
echo "PASS: an unenrolled received sender remains unknown with no inferred human"

echo "Proving exported mail with only public bytes, real DNS and public registry reads"
encrypted_mail="$(run_cli alice mail send --e2ee --to-address beta.example.net/bob --subject 'encrypted export' --body 'outside encrypted proof' --json)"
ENCRYPTED_MAIL_ID="$(printf '%s' "$encrypted_mail" | json_field message_id)"
[[ -n "$ENCRYPTED_MAIL_ID" ]]
mkdir -p "$RUNTIME/envelopes"
run_cli bob mail show --message-id "$MAIL_ID" --envelope > "$RUNTIME/envelopes/adopted.json"
run_cli bob mail show --message-id "$PLAIN_MAIL_ID" --envelope > "$RUNTIME/envelopes/chainless.json"
run_cli bob mail show --message-id "$ENCRYPTED_MAIL_ID" --envelope > "$RUNTIME/envelopes/encrypted.json"
# Unlike the recipient container, this outsider has no identity volume at all.
# Its only bind mount is the exported messages; its HOME and cwd are fresh.
verify_export() {
  [[ -n "$CLI_IMAGE_ID" ]] || { echo "Cannot launch export verifier: CLI image ID is empty" >&2; return 1; }
  docker run --rm --network "${PROJECT}_default" --dns "$DNS_IP" \
    -v "$RUNTIME/envelopes:/envelopes:ro" --entrypoint python3 \
    "$CLI_IMAGE_ID" /usr/local/bin/cross-registry-offline-verifier.py "$1" "$ALICE_HUMAN"
}
verify_export controls
# These artifacts use the real second registry/controller and original sender
# key. Their signatures are valid; they differ only at the claimed tree domain.
compose run --rm -T --no-deps -v "$RUNTIME/envelopes:/envelopes" --entrypoint id-tree-verifier cli cross-domain-fixtures
verify_export cross-domain
cp "$WORK_DIR/alice/.aw/id-chain.json" "$WORK_DIR/alice-chain-original.json"
for presentation in foreign-domain mixed-domains; do
  python3 - "$RUNTIME/envelopes/$presentation.json" "$WORK_DIR/alice/.aw/id-chain.json" <<'PYDOMAIN'
import json, sys
from pathlib import Path
export = json.loads(Path(sys.argv[1]).read_text())
Path(sys.argv[2]).write_text(json.dumps(export["id_chain"], sort_keys=True, separators=(",", ":")))
PYDOMAIN
  run_cli alice who --json | python3 -c '
import json,sys
raw=sys.stdin.read(); result=json.loads(raw[raw.find("{"):])
assert result["identity_valid"] is False and result["reason"] == "domain_mismatch", result
assert result["human_id"] is None and result["kind"] is None and "chain" not in result, result
'
done
mv "$WORK_DIR/alice-chain-original.json" "$WORK_DIR/alice/.aw/id-chain.json"
[[ "$(who_json alice)" == "$ALICE_WHO" ]]
echo "PASS: who refuses foreign enrollment and mixed-domain chains, then verifies the restored neighboring chain"
compose stop awid-a
verify_export unavailable
compose start awid-a
wait_health awid-a "$AWID_A_URL" awid-a
publish_dns "$BOB_CONTROLLER" "$BOB_CONTROLLER"
dns_changed=0
for _ in $(seq 1 30); do
  if ! seen="$(run_cli alice id namespace check-txt --domain alpha.example.com --json 2>&1)" \
    && [[ "$seen" == *"DNS controller $BOB_CONTROLLER does not match local controller $ALICE_CONTROLLER"* ]]; then
    dns_changed=1; break
  fi
  sleep 1
done
[[ "$dns_changed" == 1 ]] || { printf '%s\n' "$seen" >&2; exit 1; }
verify_export dns-root
publish_dns "$ALICE_CONTROLLER" "$BOB_CONTROLLER"
# CoreDNS reload is asynchronous; establish restoration before later controls.
dns_restored=0
for _ in $(seq 1 30); do
  if run_cli alice id namespace check-txt --domain alpha.example.com --json >/dev/null 2>&1; then
    dns_restored=1; break
  fi
  sleep 1
done
[[ "$dns_restored" == 1 ]]

echo "Proving team membership removal is not ID revocation"
removed="$(run_cli alice id team remove-member --team alpha --namespace alpha.example.com --member alpha.example.com/alice --json)"
removed_certificate="$(printf '%s' "$removed" | json_field certificate_id)"
[[ -n "$removed_certificate" ]]
[[ "$(curl -sS "$AWID_A_URL/v1/namespaces/alpha.example.com/teams/alpha/certificates/$removed_certificate/status" | json_field status)" == revoked ]]
[[ "$(who_json alice)" == "$ALICE_WHO" ]]
echo "PASS: removing alice from team alpha revokes her team certificate and leaves her ID chain verified"

# Self-revocation is ID authority, independent of the removed team membership.
# Run it last so the other live-sender controls keep their valid neighboring case.
run_cli alice id revoke "$ALICE_DID_AW" --json >/dev/null
verify_export revoked

echo "PASS: real DNS, Secret Service, PTY, constructor chains, unchanged resume, outsider verification, mail and chat across disjoint registries"

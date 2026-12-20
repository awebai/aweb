#!/usr/bin/env bash
# Real AWID + aweb + Folio + aw + channel-core acceptance. No mocks.
# The services and client share one compose network; no host ports are needed.
# Builds the CLI and channel consumer from this exact checkout inside Docker.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
EVIDENCE="${FOLIO_WAKE_EVIDENCE:-${CANDIDATE_LOG_DIR:+$CANDIDATE_LOG_DIR/folio-wakes}}"
EVIDENCE="${EVIDENCE:-$(mktemp -d /tmp/folio-wakes-evidence.XXXXXX)}"
mkdir -p "$EVIDENCE"
export FOLIO_WAKES_PROJECT="${FOLIO_WAKES_PROJECT:-${AWEB_CANDIDATE_RESOURCE_LABEL:-abrm}-folio}"
COMPOSE=(docker compose -p "$FOLIO_WAKES_PROJECT" --project-directory "$ROOT" -f "$ROOT/scripts/e2e/folio-wakes.compose.yml")
# FOLIO_WAKES_NATIVE_ONLY=1 builds and runs only the native aweb client beside
# the services, on the normal registry profile (folio-wakes-native.compose.yml):
# the frozen aw client is neither built nor run. FOLIO_WAKES_NATIVE_APPS=tasks
# selects the released Tasks alone; the default is Tasks and Folio. Otherwise
# the lane runs the frozen client alone.
NATIVE_ONLY=0
if [[ "${FOLIO_WAKES_NATIVE_ONLY:-0}" == 1 ]]; then
  NATIVE_ONLY=1
  COMPOSE+=(-f "$ROOT/scripts/e2e/folio-wakes-native.compose.yml")
  # The registry's and its paired server's operator credential, fresh for this
  # run and held by those two services only.
  FOLIO_WAKES_AWID_SERVICE_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  export FOLIO_WAKES_AWID_SERVICE_TOKEN
fi
BUILDER="${BUILDX_BUILDER:-$FOLIO_WAKES_PROJECT-builder-$$}"
OWN_BUILDER=0
SEED="$FOLIO_WAKES_PROJECT-seed-$$"
export FOLIO_WAKES_ORIGIN=https://folio-wakes.test:8765
export FOLIO_WAKES_APP_KEY_FILES='{}'
# The commands that build, start and run the lane, as launched.
launched() {
  local step=$1
  shift
  printf '%s: %s\n' "$step" "$*" >>"$EVIDENCE/commands.txt"
  "$@"
}
# A cleanup step that fails is reported, and fails a run that had not failed.
cleanup_failed() {
  echo "cleanup: $1 failed" >&2
  if [[ "$status" == 0 ]]; then
    status=1
  fi
}
cleanup() {
  status=$?
  "${COMPOSE[@]}" unpause aweb >/dev/null 2>&1 || true
  "${COMPOSE[@]}" logs --no-color >"$EVIDENCE/services.log" 2>&1 || true
  # The seed mounts project volumes (in the native selection, the registry's
  # key): it goes first, so that down -v can remove them.
  if docker container inspect "$SEED" >/dev/null 2>&1 &&
    ! docker container rm -f "$SEED" >/dev/null; then
    cleanup_failed "removing seed $SEED"
  fi
  "${COMPOSE[@]}" down -v --rmi local --remove-orphans || cleanup_failed "compose down"
  if [[ "$OWN_BUILDER" == 1 ]]; then
    docker buildx rm "$BUILDER" >/dev/null 2>&1 || true
  fi
  echo "Evidence: $EVIDENCE"
  exit "$status"
}
if [[ -n "$(docker ps -aq --filter "label=com.docker.compose.project=$FOLIO_WAKES_PROJECT")" ]]; then
  echo "$FOLIO_WAKES_PROJECT project already exists; finish its owner-run gate first" >&2
  exit 1
fi
trap cleanup EXIT
if [[ -z "${BUILDX_BUILDER:-}" ]]; then
  docker buildx create --name "$BUILDER" --driver docker-container \
    --driver-opt memory=2g >/dev/null
  OWN_BUILDER=1
fi
BUILT=()
STARTED=(postgres redis awid aweb)
if [[ "$NATIVE_ONLY" == 1 ]]; then
  BUILT=(awid aweb native)
  STARTED+=(front)
fi
launched build "${COMPOSE[@]}" build --builder "$BUILDER" ${BUILT[@]+"${BUILT[@]}"} >"$EVIDENCE/build.log" 2>&1
# Named volumes and Docker API copies also work when this runner is a container;
# bind paths in that container would otherwise be resolved on the daemon's host.
if [[ "$NATIVE_ONLY" != 1 ]]; then
  "${COMPOSE[@]}" create --no-build folio
fi
SEED_REGISTRY=()
if [[ "$NATIVE_ONLY" == 1 ]]; then
  # The registry's standing key, written into the volume only awid mounts.
  SEED_REGISTRY=(-v "$FOLIO_WAKES_PROJECT-registry-secrets:/registry-secrets"
    -e FOLIO_WAKES_REGISTRY_SECRETS=/registry-secrets)
fi
docker create --name "$SEED" --user 0 --entrypoint /app/.venv/bin/python \
  -v "$FOLIO_WAKES_PROJECT-fixture:/fixture" -v "$FOLIO_WAKES_PROJECT-zones:/zones" \
  -v "$FOLIO_WAKES_PROJECT-barrier:/barrier" ${SEED_REGISTRY[@]+"${SEED_REGISTRY[@]}"} \
  -e PYTHONPATH=/fixture/test-support \
  "$FOLIO_WAKES_PROJECT-aweb" /fixture/e2e/folio_wakes_prepare.py >/dev/null
docker cp "$ROOT/scripts/e2e/." "$SEED:/fixture/e2e"
# The test support is the aweb-naapp-testing release server/uv.lock pins.
TEST_SUPPORT="$(cd "$ROOT/server" && uv run --frozen python -c \
  'import aweb_naapp_testing, pathlib; print(pathlib.Path(aweb_naapp_testing.__file__).resolve().parent)')"
SUPPORT_STAGE="$(mktemp -d)"
cp -R "$TEST_SUPPORT" "$SUPPORT_STAGE/aweb_naapp_testing"
docker cp "$SUPPORT_STAGE/." "$SEED:/fixture/test-support"
rm -rf "$SUPPORT_STAGE"
docker start -a "$SEED"
docker container rm "$SEED" >/dev/null
"${COMPOSE[@]}" up --no-build -d dns
FOLIO_WAKES_DNS_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' \
  "$("${COMPOSE[@]}" ps -q dns)")"
export FOLIO_WAKES_DNS_IP
if [[ "$NATIVE_ONLY" == 1 ]]; then
  # The configuration that starts, checked as the normal registry profile and
  # kept with the operator token redacted.
  "${COMPOSE[@]}" config --format json |
    python3 "$ROOT/scripts/e2e/folio_wakes_profile.py" FOLIO_WAKES_AWID_SERVICE_TOKEN \
      >"$EVIDENCE/native-profile.json"
fi
launched up "${COMPOSE[@]}" up --no-build -d --wait "${STARTED[@]}"
for database in library tasks folio; do
  "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U aweb -d aweb \
    -c "CREATE DATABASE $database OWNER aweb"
done
git -C "$ROOT" rev-parse HEAD >"$EVIDENCE/source-sha.txt"
if [[ "$NATIVE_ONLY" == 1 ]]; then
  # The native aweb client: install and approval of the released Tasks and
  # Folio, their refusals, and grant mint binding their tools.
  launched run "${COMPOSE[@]}" run --rm --no-deps native 2>&1 | tee "$EVIDENCE/native.log"
else
  launched run "${COMPOSE[@]}" run --rm --no-deps client 2>&1 | tee "$EVIDENCE/acceptance.log"
fi

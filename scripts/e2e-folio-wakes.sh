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
BUILDER="${BUILDX_BUILDER:-$FOLIO_WAKES_PROJECT-builder-$$}"
OWN_BUILDER=0
SEED="$FOLIO_WAKES_PROJECT-seed-$$"
export FOLIO_WAKES_ORIGIN=https://folio-wakes.test:8765
export FOLIO_WAKES_APP_KEY_FILES='{}'
cleanup() {
  status=$?
  "${COMPOSE[@]}" unpause aweb >/dev/null 2>&1 || true
  "${COMPOSE[@]}" logs --no-color >"$EVIDENCE/services.log" 2>&1 || true
  "${COMPOSE[@]}" down -v --rmi local --remove-orphans || status=1
  docker container rm -f "$SEED" >/dev/null 2>&1 || true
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
# FOLIO_WAKES_NATIVE_ONLY=1 builds and runs only the native aweb client beside
# the services: the frozen aw client is neither built nor run.
BUILT=()
if [[ "${FOLIO_WAKES_NATIVE_ONLY:-0}" == 1 ]]; then
  BUILT=(awid aweb native)
fi
"${COMPOSE[@]}" build --builder "$BUILDER" ${BUILT[@]+"${BUILT[@]}"} >"$EVIDENCE/build.log" 2>&1
# Named volumes and Docker API copies also work when this runner is a container;
# bind paths in that container would otherwise be resolved on the daemon's host.
"${COMPOSE[@]}" create --no-build folio
docker create --name "$SEED" --user 0 --entrypoint /app/.venv/bin/python \
  -v "$FOLIO_WAKES_PROJECT-fixture:/fixture" -v "$FOLIO_WAKES_PROJECT-zones:/zones" \
  -v "$FOLIO_WAKES_PROJECT-barrier:/barrier" \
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
"${COMPOSE[@]}" up --no-build -d --wait postgres redis awid aweb
for database in library tasks folio; do
  "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U aweb -d aweb \
    -c "CREATE DATABASE $database OWNER aweb"
done
git -C "$ROOT" rev-parse HEAD >"$EVIDENCE/source-sha.txt"
if [[ "${FOLIO_WAKES_NATIVE_ONLY:-0}" != 1 ]]; then
  "${COMPOSE[@]}" run --rm --no-deps client 2>&1 | tee "$EVIDENCE/acceptance.log"
fi
# The native aweb client, on the same services: install and approval of Folio
# and Tasks, their refusals, and grant mint binding their tools.
"${COMPOSE[@]}" run --rm --no-deps native 2>&1 | tee "$EVIDENCE/native.log"

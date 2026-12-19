#!/usr/bin/env bash
#
# The CLI real-stack e2e's stack: bring up awid + aweb on one network
# (docker-compose.e2e.yml), or tear it down and prove nothing is left.
#
# Usage:
#   ./scripts/e2e-cli-stack.sh up|down
#     up    build + start the stack, wait until healthy, leave running
#     down  tear the stack down and remove all state (-v)
#
# Environment overrides:
#   CLI_E2E_AWID_PORT      awid host port      (default: 18010)
#   CLI_E2E_AWEB_PORT      aweb host port      (default: 18000)
#   CLI_E2E_POSTGRES_PORT  postgres host port  (default: 55432)

set -euo pipefail

ACTION="${1:-}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$REPO_ROOT/scripts/journey-network.sh"
COMPOSE_FILE="$REPO_ROOT/docker-compose.e2e.yml"
# Per-worktree compose project name so concurrent runs from different checkouts
# (e.g. an author and a reviewer worktree) never tear down each other's stack.
# Stable for a given checkout, so up and down within one run target one stack.
PROJECT="${CLI_E2E_PROJECT:-aweb-e2e-stack-$(printf '%s' "$REPO_ROOT" | cksum | cut -d' ' -f1)}"
COMPOSE=(docker compose -p "$PROJECT" -f "$COMPOSE_FILE")
# Optional overlay compose file, appended only when set. CI uses it to add the
# buildx GHA layer-cache config (docker-compose.e2e.cache.yml); local runs leave
# it unset and are unaffected.
if [[ -n "${CLI_E2E_COMPOSE_OVERLAY:-}" ]]; then
  COMPOSE+=(-f "$CLI_E2E_COMPOSE_OVERLAY")
fi

AWID_PORT="${CLI_E2E_AWID_PORT:-18010}"
AWEB_PORT="${CLI_E2E_AWEB_PORT:-18000}"
DOCKER_PUBLISHED_HOST="${AWEB_DOCKER_PUBLISHED_HOST:-127.0.0.1}"
case "$DOCKER_PUBLISHED_HOST" in
  127.0.0.1|aweb-docker.test) ;;
  *) echo "unsupported AWEB_DOCKER_PUBLISHED_HOST: $DOCKER_PUBLISHED_HOST" >&2; exit 2 ;;
esac

AWID_URL="$(journey_url "$PROJECT" awid 8010 "http://$DOCKER_PUBLISHED_HOST:$AWID_PORT")"
AWEB_URL="$(journey_url "$PROJECT" aweb 8000 "http://$DOCKER_PUBLISHED_HOST:$AWEB_PORT")"

# Keep every advertised public endpoint in lockstep with the published-host probes.
export CLI_E2E_AWEB_PUBLIC_ORIGIN="${CLI_E2E_AWEB_PUBLIC_ORIGIN:-$AWEB_URL}"
export CLI_E2E_AWID_PUBLIC_REGISTRY_URL="${CLI_E2E_AWID_PUBLIC_REGISTRY_URL:-$AWID_URL}"
# Pin the published ports compose binds so they match the health-check URLs.
export CLI_E2E_AWID_PORT="$AWID_PORT"
export CLI_E2E_AWEB_PORT="$AWEB_PORT"
export CLI_E2E_POSTGRES_PORT="${CLI_E2E_POSTGRES_PORT:-55432}"

wait_health() {
  local label="$1" url="$2"
  echo "Waiting for $label health ($url)..."
  for _ in $(seq 1 90); do
    if curl -sf "$url" >/dev/null 2>&1; then
      echo "  $label healthy"
      return 0
    fi
    sleep 2
  done
  echo "  FATAL: $label never became healthy" >&2
  "${COMPOSE[@]}" ps >&2 || true
  "${COMPOSE[@]}" logs --tail=40 >&2 || true
  return 1
}

assert_project_absent() {
  local containers networks volumes images
  containers="$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT")"
  networks="$(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT")"
  volumes="$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT")"
  images="$(docker images -q --filter "label=com.docker.compose.project=$PROJECT")"
  if [[ -n "$containers$networks$volumes$images" ]]; then
    echo "FATAL: Compose project $PROJECT left container/network/volume/image residue" >&2
    echo "  containers=${containers:-none} networks=${networks:-none} volumes=${volumes:-none} images=${images:-none}" >&2
    return 1
  fi
}

remove_stack() {
  "${COMPOSE[@]}" down -v --rmi local --remove-orphans
  assert_project_absent
}

stack_up() {
  echo "=== Building and starting the stack ==="
  # Reset this exact project first and prove it has no residue. A failed reset
  # must not silently reuse state or redirect cleanup to another invocation.
  remove_stack
  "${COMPOSE[@]}" up --build -d
  wait_health awid "$AWID_URL/health"
  wait_health aweb "$AWEB_URL/health"
  echo "  stack healthy: awid=$AWID_URL aweb=$AWEB_URL"
}

stack_down() {
  echo "=== Tearing down the stack (removing all state) ==="
  remove_stack
}

case "$ACTION" in
  up)
    stack_up
    ;;
  down)
    stack_down
    ;;
  *)
    echo "unknown action: ${ACTION:-none} (use: up|down)" >&2
    exit 2
    ;;
esac

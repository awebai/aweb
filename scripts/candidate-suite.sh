#!/usr/bin/env bash
# The OSS product proof. The entry point selects missing stages; this script
# runs their existing product targets and writes their real results.
set -euo pipefail

log_dir="${CANDIDATE_LOG_DIR:?CANDIDATE_LOG_DIR is required}"
# A gate lane names its own summary file; the wrapper merges it when the lane
# ends. An argument, not the environment: targets that run this script
# themselves (the gate's own tests) must write their own log directory.
summary="$log_dir/summary.tsv"
if [[ "${1:-}" == "--summary" ]]; then
  summary="${2:?--summary needs a path}"
  shift 2
fi

timing_tool="$(dirname "${BASH_SOURCE[0]}")/candidate_timing.py"
mark_suite() {
  python3 "$timing_tool" "$summary.timing.tsv" "$@" ||
    printf 'candidate timing unavailable for %s\n' "$summary" >&2
}

target_result() {
  local target="$1" verdict="$2" elapsed="$3" note="${4:-}"
  printf 'candidate: %s %s%s\n' "$target" "$verdict" "${note:+ ($note)}"
  printf '%s/%s\t%s\t%s\t%ss\t%s\n' \
    "$stage" "$target" "$verdict" "$target_log" "$elapsed" "$note" >> "$summary"
}

run_step() {
  local target="$1" started=$SECONDS status
  shift
  printf '\n=== candidate: %s ===\n' "$target"
  mark_suite step "$stage/$target" begin
  if "$@"; then
    mark_suite step "$stage/$target" end "exit=0"
    target_result "$target" PASSED "$((SECONDS-started))" "${step_note:-}"
  else
    status=$?
    mark_suite step "$stage/$target" end "exit=$status"
    if [[ "$stage_status" == 0 ]]; then stage_status=$status; fi
    target_result "$target" FAILED "$((SECONDS-started))" "exit $status${step_note:+; $step_note}"
  fi
}

run() {
  # These journeys use the CLI built in this runner. The other integration
  # targets build their own inputs or have no dependency on a stage artifact.
  case "$stage/$1" in
    integration/_candidate-oats)
      if grep -Eq '^(artifacts|integration)/build'$'\tFAILED\t' "$summary"; then
        if [[ "$stage_status" == 0 ]]; then stage_status=1; fi
        mark_suite step "$stage/$1" skipped 'build FAILED'
        target_result "$1" SKIPPED 0 "build FAILED"
        return
      fi ;;
  esac
  run_step "$1" make "$1"
}

# The unit suites. scripts/test-egress/docker.py runs every suite concurrently
# in its own runner, with its own Postgres and Redis.
unit_suites() {
  printf '%s\n' test-server test-awid test-key-holder test-mailbox-verifier
  printf '%s\n' test-cli test-aweb-cli test-cli-auth-v2 _candidate-unit-channel _candidate-unit-channel-core _candidate-unit-pi
}
if [[ "${1:-}" == "--list-unit-suites" ]]; then
  unit_suites
  exit
fi
if [[ "${1:-}" == "--isolated-suite" ]]; then
  export TEST_EGRESS_RUNNER=
  stage=unit
  suite="${2:?--isolated-suite needs a suite name}"
  [[ " $(unit_suites | tr '\n' ' ') " == *" $suite "* ]] || { echo "unknown unit suite: $suite" >&2; exit 2; }
  target_log="test-egress/$suite/suite.log"
  stage_status=0
  : > "$summary"
  run "$suite"
  exit "$stage_status"
fi

all_stages="static checks user-paths unit artifacts integration"
# Runs only when it is named: it needs a delivered release pair.
named_stages="installed-journeys"
requested="${1:-$all_stages}"
selected=" "
for stage in $requested; do
  case "$stage" in static|checks|user-paths|installed-journeys|unit|artifacts|integration) ;; *) echo "unknown candidate stage: $stage" >&2; exit 2;; esac
  selected+="$stage "
done

host_published_port() {
  cat "$log_dir/host-published-port.log" || return
  return "${CANDIDATE_HOST_PORT_STATUS:-0}"
}

# Source safeguards of what ships: minutes, no services. A failure here stops
# the run before any later stage starts. Type checks run in pull-request CI.
static() {
  local -x AW_FROZEN_MODE=--frozen-aw-release AW_FROZEN_BASE=refs/remotes/origin/main
  run check-aw-frozen
  run test-identity-primitives
  run test-sot-source-inventories
  run test-vector-provenance
  run check-private-boundary
}
checks() {
  run check-product-table-writes
  run_step host-published-port host_published_port
  run check-generated-copies
  run test-generated-copies
  run _candidate-gate-docker-boundaries
  run _candidate-gate-compose-adoption
  run test-shipping
  run check-aw-commit-repo-stamp
  run check-cli-go-tidy
  run check-cli-release-vcs-stamps
  run test-python-locks
  run test-federation-error-reference
  run test-federation-authority-mutations
  run test-federation-harness
  run test-hermes-platform-source
  run test-cli-reference
  run test-mcp-tools-reference
  run _candidate-channel-version
  run check-a2a-copy-guardrails
  run test-go-vulnerability-audit
  run check-go-vulnerability-audit
}
user-paths() {
  run e2e-user-paths
}
# One case alone (installed_cases.py) says so on its target's row and its stage's.
installed_note="${AWEB_GATE_INSTALLED_CASE:+case $AWEB_GATE_INSTALLED_CASE alone; not the installed lane}"
installed-journeys() {
  local step_note="$installed_note"
  run e2e-installed-journeys
}
unit() {
  prepare_node
  run _candidate-unit-aw
  run test-cli-released-home
  run _candidate-unit-suites
  if [[ -f "$log_dir/test-egress/summary.tsv" ]]; then
    cat "$log_dir/test-egress/summary.tsv" >> "$summary"
  fi
}
artifacts() {
  prepare_node
  run check-node-audit
  prepare_cli
  run _candidate-artifact-server
  run _candidate-artifact-awid-package
  run _candidate-artifact-awid-image
  run _candidate-artifact-channel
  run _candidate-artifact-pi
  run _candidate-artifact-skills
  run _candidate-artifact-a2a-image
}
integration() {
  prepare_node
  prepare_cli
  run freshness
  run test-channel-core-process-guard
  run _candidate-oats
  run _candidate-oats-proof-helpers
  run test-tmux-guard
  # The native journeys and the guards they share. The released aw's lanes
  # (test-a2a-gateway-e2e, test-channel-integration, test-e2e-oss-journey,
  # test-federation-oss-e2e, e2e-folio-wakes) pair with the frozen
  # registry (docs/awid-controller-requests.md, "Rollout and measurement") and
  # run in main's gate.
  run test-e2e-controls
  run test-federation-authority-e2e
  # A release's built server wheel keeps its federation journey.
  if [[ -n "${AWEB_CANDIDATE_RELEASE_FILES:-}" ]]; then
    run test-federation-oss-e2e
  fi
  run test-native-federation-e2e
  run e2e-folio-wakes-native
  run test-npm-exact-publish
  run test-pypi-exact-publish
  run test-oci-exact-publish
}

prepare_node() {
  if ! grep -Eq '^(unit|artifacts|integration)/_candidate-node-deps'$'\t' "$summary"; then
    run _candidate-node-deps
  fi
}

prepare_cli() {
  # A reused artifact stage has no files in this runner.
  if ! grep -Eq '^(artifacts|integration)/build'$'\t' "$summary"; then
    run build
  fi
}

suite_status=0
static_failed=0
: > "$summary"
for stage in $all_stages $named_stages; do
  [[ "$selected" == *" $stage "* ]] || continue
  if [[ "$static_failed" == 1 ]]; then
    mark_suite stage "$stage" not-run 'static FAILED'
    printf 'candidate: %s NOT-RUN (static FAILED)\n' "$stage"
    printf '%s\tNOT-RUN\t-\t0s\tstatic FAILED\n' "$stage" >> "$summary"
    continue
  fi
  started=$SECONDS
  target_log="$stage.log"
  mark_suite stage "$stage" begin
  set +e
  ( set -e; stage_status=0; "$stage"; exit "$stage_status" ) 2>&1 | tee "$log_dir/$stage.log"
  statuses=("${PIPESTATUS[@]}")
  set -e
  status=${statuses[0]}
  if [[ "${statuses[1]}" != 0 ]]; then status=${statuses[1]}; fi
  mark_suite stage "$stage" end "exit=$status"
  if [[ "$status" == 0 ]]; then
    result=PASSED
  else
    result=FAILED
    if [[ "$suite_status" == 0 ]]; then suite_status=$status; fi
    if [[ "$stage" == static ]]; then static_failed=1; fi
  fi
  coverage=""
  if [[ "$stage" == user-paths && -f "$log_dir/user-paths/coverage-summary.txt" ]]; then
    coverage="$(cat "$log_dir/user-paths/coverage-summary.txt")"
    printf 'user-paths coverage: %s\n' "$coverage"
  fi
  if [[ "$stage" == installed-journeys ]]; then coverage="$installed_note"; fi
  printf '%s\t%s\t%s.log\t%ss\t%s\n' "$stage" "$result" "$stage" "$((SECONDS-started))" "$coverage" >> "$summary"
  # The wrapper records a passed stage in the ledger when it reads this line.
  printf 'candidate stage-verdict: %s %s\n' "$stage" "$result"
done
if [[ "$suite_status" == 0 ]]; then
  printf '\ncandidate suite PASSED\n'
else
  printf '\ncandidate suite FAILED\n'
fi
exit "$suite_status"

#!/usr/bin/env bash
# Sourced by the gate after declaring its per-run resource names.
cleanup_work() {
  case "$work" in
    /|"$ROOT"|"$ROOT"/*) return 1 ;;
    */aweb-candidate-work.*) rm -rf -- "$work" || return 1 ;;
    *) return 1 ;;
  esac
  # Includes run-owned Compose overlays, even after their CLI was SIGKILLed.
  [[ ! -e "$work" ]]
}

# The run's staged installed pair is read-only while its lane and worlds use it (stage_installed_pair.py). Once
# every runner and container is gone, only that copy's own directory becomes owner-writable, so the work
# directory's removal can take its three files; nothing else in the work directory changes mode.
release_installed_pair() {
  [[ -n "${installed_pair:-}" && -e "$installed_pair" ]] || return 0
  [[ "$installed_pair" == "$work/docker-bind/installed-pair" && -d "$installed_pair" && ! -L "$installed_pair" ]] \
    || return 1
  chmod u+w "$installed_pair"
}

# The cleanup verdict, which the VM supervisor reads back as its receipt.
write_cleanup_verdict() {
  if [[ "$1" -ne 0 ]]; then
    printf 'candidate gate cleanup FAILED\n' | tee -a "$LOG_DIR/wrapper-verdict.log" >&2
  else
    printf 'candidate gate cleanup PASSED\n' | tee -a "$LOG_DIR/wrapper-verdict.log"
  fi
}

# Records why cleanup failed beside the resources it checked.
cleanup_failure() {
  cleanup_status=1
  printf 'cleanup-failure\t%s\n' "$1" >> "$LOG_DIR/owned-resources.tsv"
}

cleanup() {
  local original_status="${1:-$?}" cleanup_status=0 resource filter ids item
  local -a filters list remove runners
  trap - EXIT
  trap '' INT TERM
  set +e
  python3 "$ROOT/scripts/candidate_timing.py" "$LOG_DIR/gate-timing.tsv" phase cleanup begin
  filters=("aweb.candidate-gate=$resource_label")
  for item in "${suite_projects[@]}"; do filters+=("com.docker.compose.project=$item"); done
  # Stop every runner before removing anything it could recreate: the run's
  # runner and each stage lane's runner the manifest names.
  # A signal that reached the runner's docker run --rm CLI also makes the
  # daemon remove it, so this removal can fail with "already in progress"
  # while the runner disappears. Here and below, absence is the proof, not the
  # removal command's exit.
  runners=("$runner_name")
  while IFS=$'\t' read -r resource item; do
    [[ "$resource" != runner ]] || runners+=("$item")
  done < "$LOG_DIR/owned-resources.tsv"
  for item in "${runners[@]}"; do
    docker container inspect "$item" >/dev/null 2>&1 || continue
    docker rm -fv "$item" >/dev/null 2>&1
    for _ in {1..100}; do
      docker container inspect "$item" >/dev/null 2>&1 || break
      sleep .1
    done
    ! docker container inspect "$item" >/dev/null 2>&1 || cleanup_failure "runner $item still present"
  done
  while IFS=$'\t' read -r resource item; do
    [[ "$resource" != compose-project ]] || filters+=("com.docker.compose.project=$item")
  done < "$LOG_DIR/owned-resources.tsv"
  for resource in container network volume image; do
    case "$resource" in
      container) list=(docker ps -aq); remove=(docker rm -fv) ;;
      network) list=(docker network ls -q); remove=(docker network rm) ;;
      volume) list=(docker volume ls -q); remove=(docker volume rm) ;;
      image) list=(docker images -q); remove=(docker image rm -f) ;;
    esac
    for filter in "${filters[@]}"; do
      ids="$("${list[@]}" --filter "label=$filter" | sort -u)" || cleanup_failure "cannot list $resource $filter"
      for item in $ids; do
        printf '%s\t%s\n' "$resource" "$item" >> "$LOG_DIR/owned-resources.tsv"
        "${remove[@]}" "$item" >/dev/null 2>&1
      done
      ids="$("${list[@]}" --filter "label=$filter")" || cleanup_failure "cannot list $resource $filter"
      printf 'absence-filter\t%s\t%s\t%s\n' "$resource" "$filter" "${ids:-none}" >> "$LOG_DIR/owned-resources.tsv"
      if [[ -n "$ids" ]]; then
        printf 'candidate gate cleanup residue: %s %s %s\n' "$resource" "$filter" "$ids" >&2
        cleanup_failure "$resource residue $filter"
      fi
    done
  done
  # Every builder name in this manifest was allocated by this run's wrapper.
  # The host owns its own buildx config; nested configs may already be gone.
  while IFS=$'\t' read -r resource item; do
    [[ "$resource" == builder ]] || continue
    BUILDX_CONFIG="$buildx_config" docker buildx rm --force "$item" >/dev/null 2>&1
    if docker container inspect "buildx_buildkit_${item}0" >/dev/null 2>&1; then
      docker rm -fv "buildx_buildkit_${item}0" >/dev/null 2>&1
    fi
    if docker volume inspect "buildx_buildkit_${item}0_state" >/dev/null 2>&1; then
      docker volume rm "buildx_buildkit_${item}0_state" >/dev/null 2>&1
    fi
    ! docker container inspect "buildx_buildkit_${item}0" >/dev/null 2>&1 || cleanup_failure "builder container $item still present"
    ! docker volume inspect "buildx_buildkit_${item}0_state" >/dev/null 2>&1 || cleanup_failure "builder volume $item still present"
    ! BUILDX_CONFIG="$buildx_config" docker buildx inspect "$item" >/dev/null 2>&1 || cleanup_failure "builder $item still present"
  done < "$LOG_DIR/owned-resources.tsv"
  if docker image inspect "$IMAGE" >/dev/null 2>&1; then
    docker image rm "$IMAGE" >/dev/null 2>&1
  fi
  ! docker image inspect "$IMAGE" >/dev/null 2>&1 || cleanup_failure "gate image still present"
  # A daemon outage must not look like successful absence checks.
  docker info >/dev/null 2>&1 || cleanup_failure "docker daemon unavailable"
  release_installed_pair || cleanup_failure "installed pair copy not released"
  cleanup_work || cleanup_failure "work directory not removed"
  printf 'absence-check\tstatus=%s\n' "$cleanup_status" >> "$LOG_DIR/owned-resources.tsv"
  if [[ -f "$LOG_DIR/host-before.json" ]]; then
    python3 "$ROOT/scripts/candidate-host-pressure.py" settle \
      "$LOG_DIR/host-before.json" "$LOG_DIR" || cleanup_failure "host resources not recovered"
  else
    cleanup_failure "no host baseline"
  fi
  write_cleanup_verdict "$cleanup_status"
  python3 "$ROOT/scripts/candidate_timing.py" "$LOG_DIR/gate-timing.tsv" phase cleanup end "exit=$cleanup_status"
  [[ "$original_status" -ne 0 ]] && exit "$original_status"
  exit "$cleanup_status"
}

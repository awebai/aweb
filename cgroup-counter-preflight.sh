#!/usr/bin/env bash
# Proposed for the reviewed disposable Merak root spec. This service is only a preflight.
set -euo pipefail

if [[ $(id -u) != 0 || ! -d /opt/vm-gate/operator/vm_gate ||
      $(stat -fc %T /sys/fs/cgroup) != cgroup2fs || $(cat /proc/1/comm) != systemd ]]; then
    printf '%s\n' 'Expected the disposable Merak root runner with systemd and cgroup v2.' >&2
    exit 2
fi

slice="awebpgpreflight$$.slice"
service="awebpgpreflight$$.service"
unit="/run/systemd/system/$slice"
if [[ -e "$unit" ]]; then
    printf '%s\n' 'Counter preflight slice name is already in use.' >&2
    exit 2
fi

cleanup() {
    local status=$?
    trap - EXIT
    systemctl stop "$service" "$slice" || status=1
    systemctl reset-failed "$service" 2>/dev/null || true
    rm -f -- "$unit" || status=1
    systemctl daemon-reload || status=1
    exit "$status"
}

umask 077
printf '[Unit]\nStopWhenUnneeded=no\n[Slice]\nMemoryAccounting=yes\n' > "$unit"
trap cleanup EXIT
systemctl daemon-reload
systemctl start "$slice"
slice_group=$(systemctl show --property=ControlGroup --value "$slice")
[[ "$slice_group" == /* ]]
slice_dir="/sys/fs/cgroup$slice_group"

# Stop the probe inside its service so membership and the live unit counters can
# be checked before causing the ordinary, non-OOM process failure.
systemd-run --quiet --unit="$service" --slice="$slice"     --property=Type=exec --property=MemoryAccounting=yes     --property=MemoryMax=256000000 --property=MemorySwapMax=0     --property=Restart=no /bin/sh -c 'kill -STOP "$$"; exit 42'
service_group=$(systemctl show --property=ControlGroup --value "$service")
[[ "$service_group" == "$slice_group/"* ]]
service_dir="/sys/fs/cgroup$service_group"
pid=$(systemctl show --property=MainPID --value "$service")
[[ "$pid" =~ ^[1-9][0-9]*$ ]]

for attempt in {1..50}; do
    case $(ps -o stat= -p "$pid") in
        T*) break ;;
        *) sleep 0.1 ;;
    esac
done
[[ $(ps -o stat= -p "$pid") == T* ]]
grep -qxF "0::$service_group" "/proc/$pid/cgroup"
grep -qxF "$pid" "$service_dir/cgroup.procs"
[[ $(cat "$service_dir/memory.max") == 256000000 ]]
[[ $(cat "$service_dir/memory.swap.max") == 0 ]]
effective=$(systemctl show --property=EffectiveMemoryMax --value "$service")
[[ "$effective" =~ ^[0-9]+$ ]]
(( effective > 0 && effective <= 256000000 ))
printf '%s\n' 'Service counters before controlled exit'
cat "$service_dir/memory.peak" "$service_dir/memory.events" "$service_dir/memory.pressure"
before_peak=$(cat "$slice_dir/memory.peak")
before_events=$(cat "$slice_dir/memory.events")

systemctl kill --kill-whom=main --signal=CONT "$service"
for attempt in {1..50}; do
    [[ $(systemctl show --property=Result --value "$service") == exit-code ]] && break
    sleep 0.1
done
[[ $(systemctl show --property=Result --value "$service") == exit-code ]]
[[ $(systemctl show --property=ExecMainStatus --value "$service") == 42 ]]
[[ $(systemctl show --property=ControlGroup --value "$slice") == "$slice_group" ]]
after_peak=$(cat "$slice_dir/memory.peak")
after_events=$(cat "$slice_dir/memory.events")
[[ "$before_peak" =~ ^[0-9]+$ && "$after_peak" =~ ^[0-9]+$ ]]
(( after_peak >= before_peak && before_peak > 0 ))
for name in max oom oom_kill; do
    before=$(awk -v name="$name" '$1 == name {print $2}' <<< "$before_events")
    after=$(awk -v name="$name" '$1 == name {print $2}' <<< "$after_events")
    [[ "$before" =~ ^[0-9]+$ && "$after" =~ ^[0-9]+$ ]]
    (( after == before ))
    printf '%s before=%s after=%s\n' "$name" "$before" "$after"
done
printf 'Counter preflight observed controlled exit 42, peak before %s and after %s bytes\n' \
    "$before_peak" "$after_peak"
cat "$slice_dir/memory.pressure"

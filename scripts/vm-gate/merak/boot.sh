set -eu
# The host script passes the guest's size: merak_host.guest_size, from the host's measured capacity.
case "${VM_CPUS:-}" in ''|*[!0-9]*) echo "VM_CPUS must be a positive integer" >&2; exit 2;; esac
case "${VM_MEMORY_MIB:-}" in ''|*[!0-9]*) echo "VM_MEMORY_MIB must be a positive integer" >&2; exit 2;; esac
cd /job
genisoimage -quiet -output seed.iso -volid cidata -joliet -rock user-data meta-data network-config
qemu-img create -q -f qcow2 -F raw -b /base/disk.raw disk.qcow2
set --
case "${VM_HARNESS_MODE:-}" in
    '') scales='' ;;
    build) scales='full small' ;;
    full|small) scales=$VM_HARNESS_MODE ;;
    *) echo "invalid harness disk selection" >&2; exit 2 ;;
esac
for scale in $scales; do
    drive="file=/harness-$scale.disk,format=raw,if=none,id=awh-$scale"
    if [ "$VM_HARNESS_MODE" != build ]; then drive="$drive,readonly=on"; fi
    set -- "$@" -drive "$drive" -device "virtio-blk-pci,drive=awh-$scale,serial=awh-$scale"
done
exec qemu-system-x86_64 -enable-kvm -machine q35 -cpu host -smp "$VM_CPUS" -m "${VM_MEMORY_MIB}M" \
    -display none -serial file:/job/serial.log -monitor none -no-reboot \
    -drive file=disk.qcow2,format=qcow2,if=virtio,discard=unmap \
    -drive file=seed.iso,format=raw,media=cdrom,readonly=on \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22 \
    -device virtio-net-pci,netdev=net0,mac=52:54:00:aa:bb:01 "$@"

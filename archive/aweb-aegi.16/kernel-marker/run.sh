#!/bin/bash
set -euo pipefail
umask 077
root=$1
tree="$root/.work-permanent-wake-broker"
probe="$(cd "$(dirname "$0")" && pwd)"
scratch="$(mktemp -d "$probe/run.XXXXXX")"
source="$tree/cli/go/aweb/cmd/aweb/wake_permanent_fixture_test.go"
variant=baseline
call='readPermanentWakeReceipt(home)'
if rg -q '^func readPermanentWakeReceipt\(home string, retiring bool\)' "$tree/cli/go/aweb/cmd/aweb/wake_permanent_receipt.go"; then
  variant=corrected
  call='readPermanentWakeReceipt(home, os.Getenv("AWEB_TEST_RETAINED_WAKE_RETIRE") == "1")'
fi
cat "$source" >"$scratch/broker-probe_test.go"
sed "s/READ_KERNEL_RECEIPT/$call/" "$probe/broker-probe.go.inc" >>"$scratch/broker-probe_test.go"
jq -n --arg source "$source" --arg probe "$scratch/broker-probe_test.go" '{Replace:{($source):$probe}}' >"$scratch/overlay.json"
cd "$tree/cli/go"
go test -c -overlay "$scratch/overlay.json" -tags=permanent_run_fixture -o "$scratch/aweb" ./aweb/cmd/aweb
cd "$tree/framework"
ln -s "$root/work/framework/node_modules" node_modules
trap 'unlink node_modules' EXIT
echo "$scratch/kernel.log"
node "$probe/kernel-test.mjs" "$tree" "$scratch/aweb" "$variant" >"$scratch/kernel.log" 2>&1
cat "$scratch/kernel.log"

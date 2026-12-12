#!/usr/bin/env bash
# Run from the organization directory with the authorized operator's aweb.
set -euo pipefail

if [[ $# != 9 ]]; then
    printf '%s\n' 'Usage: apply-own-domain-permanent-agent.sh DOMAIN TEAM OWNER_DID OWNER_ISSUER OWNER_CERT RESIDENT_HOME RESIDENT_DID RESIDENT_CERT FOUNDER_HOME' >&2
    exit 2
fi

domain=$1
team=$2
owner=$3
owner_issuer=$4
owner_certificate=$5
resident_home=$6
resident=$7
resident_certificate=$8
founder_home=$9

umask 077
temp_parent=$(cd -P -- "${TMPDIR:-/tmp}" && pwd -P)
scratch=$(mktemp -d "${temp_parent%/}/aweb-permanent-apply.XXXXXXXX")
owner_handback=$scratch/owner.json
resident_handback=$scratch/resident.json
cleanup() {
    rm -f -- "$owner_handback" "$resident_handback"
    rmdir -- "$scratch"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# The owner export uses the retained selection, without a keychain fallback
# to a different person. The exact certificate ID is checked by that subject.
owner_receipt=$(env -u AWEB_IDENTITY_HOME -u AWEB_STANDING_IDENTITY_HOME \
    aweb id team fetch-cert \
    --namespace "$domain" --team "$team" --cert-id "$owner_certificate" \
    --export "$owner_handback" --json)
if [[ "$owner_receipt" != *"\"did_aw\":\"$owner\""* ||
      "$owner_receipt" != *"\"domain\":\"$owner_issuer\""* ]]; then
    printf '%s\n' 'The membership export did not come from the selected owner and issuer.' >&2
    exit 2
fi
aweb --identity-home "$resident_home" id team fetch-cert \
    --subject-id "$resident" --namespace "$domain" --team "$team" \
    --cert-id "$resident_certificate" --export "$resident_handback" --json >/dev/null

# The controller gets only the signed artifacts and its own home selection.
# aweb reads any removal confirmation from the controlling terminal.
cat -- "$owner_handback" "$resident_handback" |
    aweb org apply --home "$founder_home" --membership-evidence -

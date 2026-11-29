#!/bin/sh
# Usage: check-landing.sh <repo-dir> <ref>
set -eu

fail() {
    printf 'check-landing: %s\n' "$*" >&2
    exit 2
}

[ "$#" -eq 2 ] || fail "usage: check-landing.sh <repo-dir> <ref>"
repo=$(git -C "$1" rev-parse --show-toplevel) || fail "cannot resolve checkout root for $1"
ref=$2
tool_dir=$(CDPATH= cd -P "$(dirname "$0")" && pwd) || fail "cannot locate gate tooling"
rules="$tool_dir/landing-patterns.txt"

load_group() {
    awk -v prefix="$1=" '
        index($0, prefix) == 1 {
            count++
            pattern = substr($0, length(prefix) + 1)
        }
        END {
            if (count != 1 || pattern == "") exit 1
            print pattern
        }
    ' "$rules" || fail "cannot load pattern group $1 from $rules"
}

citations=$(load_group citations)
older_wording=$(load_group older-wording)
removed_mechanisms=$(load_group removed-mechanisms)

git -C "$repo" fetch -q --prune origin || fail "cannot fetch origin in $repo"
commit=$(git -C "$repo" rev-parse --verify --end-of-options "$ref^{commit}") ||
    fail "cannot resolve $ref to a commit in $repo"

printf '== %s %s (%s)\n' "$repo" "$ref" "$commit"
found=0
scan() {
    title=$1
    shift
    printf '%s\n' "-- $title"
    if git -C "$repo" grep -n -I -E "$@"; then
        found=1
    else
        status=$?
        [ "$status" -eq 1 ] || fail "scan failed for $title (git grep exit $status)"
    fi
}

# The catalog contains the citation patterns by design.
scan 'citations of removed designs and deleted heads' -e "$citations" "$commit" -- . \
    ':(top,exclude,literal)scripts/vm-gate/landing-patterns.txt'
scan 'wording that keeps a narrower or older thing' -i -e "$older_wording" "$commit" -- \
    docs backend/src server/src awid/src cli/go/cmd/aweb
scan 'mechanisms the agreed pages removed' -i -e "$removed_mechanisms" "$commit" -- \
    docs backend/src server/src awid/src cli/go

if [ "$found" -eq 0 ]; then
    printf '%s\n' 'No landing check matches'
fi
exit "$found"

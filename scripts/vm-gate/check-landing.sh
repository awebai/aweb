#!/bin/sh
# Usage: check-landing.sh [--frozen-aw-only] <repo-dir> <ref> [<base>]
set -eu

fail() {
    printf 'check-landing: %s\n' "$*" >&2
    exit 2
}

mode=landing
case ${1:-} in
    --frozen-aw-only|--frozen-aw-release) mode=$1; shift ;;
esac
case $mode:$# in
    landing:2|landing:3|--frozen-aw-only:2|--frozen-aw-only:3|--frozen-aw-release:3) ;;
    *) fail "usage: check-landing.sh [--frozen-aw-only] <repo-dir> <ref> [<base>]" ;;
esac
repo=$(git -C "$1" rev-parse --show-toplevel) || fail "cannot resolve checkout root for $1"
ref=$2

frozen_diff() {
    if [ "$mode" = --frozen-aw-release ]; then
        # The release gate checks the command against synchronized main.
        set -- "$@" -- cli/go/cmd/aw
    else
        # go list -deps ./cmd/aw from cli/go yields the module root and the local
        # approval, awconfig, awid, chat, cmd/aw, internal/* and run packages.
        # Freeze the whole internal tree, including packages outside that inventory.
        # go.mod and go.sum are shared build inputs for both aw and aweb.
        set -- "$@" -- cli/go/approval cli/go/awconfig cli/go/awid cli/go/chat cli/go/cmd/aw \
            cli/go/internal cli/go/run ':(top,glob)cli/go/*.go' cli/go/go.mod cli/go/go.sum
    fi
    git -C "$repo" diff --no-renames --ignore-submodules=none "$@"
}

# A frozen path may differ from the base only as frozen-aw-ordered-changes.txt
# records it: with exactly that mode and blob, or deleted.
ordered_change() {
    ordered="$(CDPATH= cd -P "$(dirname "$0")" && pwd)/frozen-aw-ordered-changes.txt"
    [ -f "$ordered" ] || return 1
    entry=$(git -C "$repo" ls-tree "$commit" -- "$1") ||
        fail "cannot read $1 in $commit"
    state=$(printf '%s\n' "$entry" | awk -F '\t' 'NR == 1 && $0 != "" { split($1, f, " "); print f[1] " " f[3] }')
    awk -v state="${state:-deleted}" -v path="$1" '
        index($0, state " ") == 1 && substr($0, length(state) + 2) == path { hit = 1 }
        END { exit !hit }
    ' "$ordered"
}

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

if [ "$mode" = landing ]; then
    tool_dir=$(CDPATH= cd -P "$(dirname "$0")" && pwd) || fail "cannot locate gate tooling"
    rules="$tool_dir/landing-patterns.txt"
    citations=$(load_group citations)
    older_wording=$(load_group older-wording)
    removed_mechanisms=$(load_group removed-mechanisms)
    git -C "$repo" fetch -q --prune origin || fail "cannot fetch origin in $repo"
fi

commit=$(git -C "$repo" rev-parse --verify --end-of-options "$ref^{commit}") ||
    fail "cannot resolve $ref to a commit in $repo"

printf '== %s %s (%s)\n' "$repo" "$ref" "$commit"
found=0

base=
default_base=refs/remotes/origin/one-organisation
if [ "$#" -eq 3 ]; then
    base=$(git -C "$repo" rev-parse --verify --end-of-options "$3^{commit}") ||
        fail "cannot resolve base $3 to a commit in $repo"
elif git -C "$repo" show-ref --verify --quiet "$default_base"; then
    # The configured fetch can leave this ref stale in a single-branch clone.
    if [ "$mode" = landing ]; then
        git -C "$repo" fetch -q --no-tags origin "+refs/heads/one-organisation:$default_base" ||
            fail "cannot refresh origin/one-organisation in $repo; supply a base"
    fi
    base=$(git -C "$repo" merge-base "$commit" "$default_base") ||
        fail "cannot find merge base with origin/one-organisation in $repo"
elif [ "$mode" = --frozen-aw-only ]; then
    fail "origin/one-organisation is missing in $repo; supply a base"
else
    # Repositories such as Pilot's still use the content checks with two arguments.
    clients=$(git -C "$repo" ls-tree --name-only "$commit" -- cli/go/cmd/aw cli/go/aweb/cmd/aweb) ||
        fail "cannot inspect client paths in $commit"
    [ -z "$clients" ] || fail "origin/one-organisation is missing in $repo; supply a base"
fi

if [ -n "$base" ]; then
    printf '%s\n' "-- frozen aw paths changed since $base"
    frozen=$(frozen_diff --name-only "$base" "$commit") ||
        fail "cannot compare frozen aw paths with $base"
    if [ -n "$frozen" ]; then
        frozen=$(printf '%s\n' "$frozen" | while IFS= read -r path; do
            ordered_change "$path" || printf '%s\n' "$path"
        done)
    fi
    if [ -n "$frozen" ]; then
        printf '%s\n' "$frozen"
        found=1
    fi
fi

[ "$mode" = landing ] || exit "$found"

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

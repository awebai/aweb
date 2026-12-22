#!/usr/bin/env bash
# Print the commit that origin's release tag TAG names now, peeled through an
# annotated tag; refuse when origin has no such tag.
#
#   scripts/aweb-release-tag-commit.sh TAG
#
# .github/workflows/aweb-release.yml publishes and reads back a release only
# while this is the commit the release was built from.
set -euo pipefail
[[ $# -eq 1 && "$1" =~ ^aweb-v[0-9A-Za-z.-]+$ ]] || { echo "usage: $0 aweb-vVERSION" >&2; exit 2; }
refs="$(git ls-remote --tags origin "refs/tags/$1" "refs/tags/$1^{}")"
peeled="$(awk -v ref="refs/tags/$1^{}" '$2 == ref { print $1 }' <<<"$refs")"
direct="$(awk -v ref="refs/tags/$1" '$2 == ref { print $1 }' <<<"$refs")"
commit="${peeled:-$direct}"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "origin has no tag $1" >&2; exit 1; }
echo "$commit"

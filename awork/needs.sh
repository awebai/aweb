# shellcheck shell=bash
# The programs that the scripts take from the PATH, for `source`. Each function looks at one of them.
# When it is not there, does not start or has another version, it says so in one line and sets
# MISSING. `needs_met` then ends the script.

OMNIGRAPH_VERSION=0.18.0
MISSING=${MISSING-}

# version_of <program> <its arguments>...: the first number with dots that it prints. It gets the
# PATH and nothing else, as from the scripts.
version_of() { env -i PATH="$PATH" "$@" 2> /dev/null | grep -oE '[0-9]+(\.[0-9]+)+' | head -n 1 || true; }
at_least() { # at_least <version> <the oldest one that is taken>
  [ -n "$1" ] || return 1
  local IFS=. i
  # shellcheck disable=SC2206
  local is=($1) oldest=($2)
  for i in 0 1 2; do
    [ "${is[i]:-0}" -eq "${oldest[i]:-0}" ] || { [ "${is[i]:-0}" -gt "${oldest[i]:-0}" ]; return; }
  done
}
missing() { # missing <program> <the version it takes> <the version found>
  local found=${3:+it is $3}
  echo "This needs \`$1\` $2 on the PATH: ${found:-there is none that starts by itself}." >&2
  MISSING=1
}

need_node() { local v; v=$(node -p process.versions.node 2> /dev/null || true); at_least "$v" 24 || missing node '24 or later' "$v"; }
need_age() {
  local v program
  for program in age age-keygen; do
    v=$(version_of "$program" --version)
    at_least "$v" 1.4.0 || missing "$program" '1.4.0 or later' "$v"
  done
}
# need_omnigraph <program>...: `omnigraph`, `omnigraph-server`
need_omnigraph() {
  local v program
  for program in "$@"; do
    v=$(version_of "$program" --version)
    [ "$v" = "$OMNIGRAPH_VERSION" ] || missing "$program" "$OMNIGRAPH_VERSION" "$v"
  done
}
need_any() { # any version of these
  local program
  for program in "$@"; do command -v "$program" > /dev/null || missing "$program" 'in any version' ''; done
}
needs_met() { [ -z "$MISSING" ] || exit 1; }

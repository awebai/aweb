#!/usr/bin/env bash
# Puts an export (export.sh) into an EMPTY base, while no server runs on it.
#
#   omnigraph cluster apply --target <folder> --config graph --as act-admin-ana
#   AWORK_ADMIN=act-admin-ana AWORK_RESTORE_IDENTITY_FILE=<file of mode 600> \
#     ./restore.sh <file.jsonl.gz.age> <folder>
#
# The first command makes the empty base. AWORK_ADMIN is the actor of any admin in graph/policies.
# AWORK_RESTORE_IDENTITY_FILE holds the private key of one of the holders of the export; only its owner
# may be able to read it. Take it away from the machine afterwards. A file that is not encrypted
# (export.sh --not-encrypted) needs no key.
#
# The script refuses a base that holds a row, a base with a server (its lock says so), and a file that
# is cut. After the load it counts the rows of each kind in the base against the file, builds the
# indexes, and frees exactly the lock that it took. When the engine refuses the load, that lock stays:
# make a new empty base then. It prints only counts. For the load, the rows are in a file in a new
# folder under TMPDIR. That folder goes when the script ends, but not when the script is killed (-9).
#
# What a restore does NOT bring back, because it is not in the file:
#   - the keys: the server gets them at its start (OMNIGRAPH_SERVER_BEARER_TOKENS_FILE or _JSON), so
#     they come from the place where you keep your secrets;
#   - who may do what, the shape and the stored queries: they are the files in graph/, and
#     `cluster apply` above puts them in. Take them from the version that made the export;
#   - the history: each row keeps its times and its persons, but the list of the commits (which key
#     wrote what, and when) starts again;
#   - what was written after the export, and any branch but main;
#   - the files that `awork` keeps on each person's machine (its settings, its log).
#
# It needs Node 24 or later, `age` 1.4.0 or later, and `omnigraph`, of the version of the server, on
# the PATH.
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: restore.sh <file.jsonl.gz.age> <folder of an empty base>" >&2; exit 2; }
HERE=$(dirname "${BASH_SOURCE[0]}")
source "$HERE/needs.sh"
need_node
need_omnigraph omnigraph
needs_met
WORK=$(mktemp -d)
# A second signal must not end this before the folder is gone.
trap 'trap "" INT TERM; rm -rf -- "${WORK:?}"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
node "$HERE/backup.ts" restore "$1" "$2" "$WORK"

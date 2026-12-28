#!/usr/bin/env bash
# One packed and encrypted file (.jsonl.gz.age) with every row of the base, from its running server.
#
#   AWORK_URL=<local address of the server> AWORK_EXPORT_KEY_FILE=<file of mode 600> AWORK_EXPORT_RECIPIENTS_FILE=<file> \
#     ./export.sh <new file.jsonl.gz.age>
#
# From the server and not from the folder, so that nobody stops working for it. It takes the key of
# `act-export`, an actor that can read and export and nothing else: from that file or from
# AWORK_EXPORT_KEY, never from the command line. The key of a person may not export.
#
# AWORK_EXPORT_RECIPIENTS_FILE holds one public line of `age` (age1…) for each holder. Only they can
# open the export, each one alone. Only the owner of that file may be able to change it. Each holder
# makes a key, and gives away the public line only:
#   age-keygen -pq=false -o <file of the private key>
#   age-keygen -y <file of the private key>     prints the public line
# With -pq=false it is a key of the older kind, with a public line of 62 characters. All of them make
# that one: `age` does not mix the two kinds. A private key has no place on the server: it opens
# every export. When all the private keys are lost, the exports are lost.
#
# The file is one state of the base. The script counts the rows of each kind against the counts that
# the server gives, before it encrypts, and tries again when somebody wrote in between. The rows are
# in memory only until they are encrypted: an export that stops leaves no text on the disk. It writes
# over no file, and prints only counts.
#
#   ./export.sh --not-encrypted <new file.jsonl.gz>
# writes a file that is NOT encrypted, for tests: everybody who gets it can read every text of the
# base. Without a file of holders and without this flag, the script refuses.
#
# It needs Node 24 or later, and `age` 1.4.0 or later on the PATH. What is not in the file: restore.sh.
set -euo pipefail

if [ $# -ne 1 ] && ! { [ $# -eq 2 ] && [ "$1" = --not-encrypted ]; }; then
  echo "usage: export.sh <new file.jsonl.gz.age> | --not-encrypted <new file.jsonl.gz>" >&2
  exit 2
fi
HERE=$(dirname "${BASH_SOURCE[0]}")
source "$HERE/needs.sh"
need_node
needs_met
exec node "$HERE/backup.ts" export "$@"

#!/bin/bash
set -euo pipefail
if [[ $# != 3 ]]; then
    echo 'usage: bash aegi14-declared-replay.sh SOURCE_TREE INSTALLED_PAIR EXACT_LOCAL_MIRROR' >&2
    exit 2
fi
fixture=$(cd "$(dirname "$0")" && pwd -P)
source_tree=$(cd "$1" && pwd -P)
export AWEB_DECLARED_TEST_PAIR=$(cd "$2" && pwd -P)
export AWEB_DECLARED_TEST_MIRROR=$(cd "$3" && pwd -P)
cd "$source_tree/cli/go"
overlay=$(mktemp "${TMPDIR:-/tmp}/aegi14-overlay.XXXXXXXX")
trap 'rm -f "$overlay"' EXIT
python3.12 - "$fixture" "$overlay" <<'PY'
import json
import os
import sys
from pathlib import Path

fixture, overlay = map(Path, sys.argv[1:])
commands = Path.cwd() / 'aweb/cmd/aweb'
host = os.environ.get('AWEB_DECLARED_HOST_TEST', 'aegi14-declared-host_test.go')
files = {
    'aegi14_declared_host_test.go': host,
    'aegi14_declared_conversation_test.go': 'aegi14-declared-conversation_test.go',
    'permanent_agent_mail_custody_test.go': 'aegi14-declared-fresh_test.go',
}
overlay.write_text(json.dumps({'Replace': {
    str(commands / target): str(fixture / test)
    for target, test in files.items()
}}))
PY
UV_NO_SYNC=1 PGHOST=127.0.0.1 PGPORT=5432 PGUSER="$(id -un)" UV_PYTHON=/opt/homebrew/bin/python3.12 \
    go test -count=1 -timeout=6m -tags=permanent_mail_custody -overlay "$overlay" \
      -run '^TestInstalledDeclaredConversation$' -v ./aweb/cmd/aweb

#!/usr/bin/env python3
"""Which CI suites a pull request's changes select.

Reads the changed paths, one per line, on standard input (`git diff --name-only --no-renames BASE...HEAD`), and
prints, for `client`, the Client CI shards as a JSON list and, for `framework`, `true` or `false`.

A pull request has no later run to catch what a suite reads from another suite's tree, so each list here is
everything the suite reads: the push runs' lists (client.yml's `touches`, framework.yml's `changes`) and the
inputs those leave to one-organisation's run. READ_BY_NONE names the trees no suite reads. Two guards run
everything: a change under .github/ or to this selector, and a path no list names.
"""

import json
import sys

# Client CI's shards (client.yml). They run together or not at all: every shard prepares and uses the same
# trees (`make prepare-native-cli-tests` syncs server, awid, key-holder, mailbox-verifier, cli/go and framework).
CLIENT_SHARDS = [("client", 3), ("awid", 1), ("server", 7)]

# Everything a Client CI shard reads: the three push lists, the whole server and awid projects (the native
# client's real stack runs the frozen server project, stack_test.go), and the framework (the client suite loads
# its files, registry_reads_test.go, and installs it).
CLIENT_CI = [
    "cli/go",
    "server",
    "awid",
    "key-holder",
    "mailbox-verifier",
    "scripts/test-egress",
    "docs",
    "test-vectors",
    "deploy/team",
    "packages",
    "framework",
]

# Everything Framework CI reads: its push list, the native client the development pair builds from cli/go
# (scripts/build-aweb-dev-pair.sh), and the bundle digest vector (scripts/test-framework-bundle.mjs).
FRAMEWORK = [
    "framework",
    "scripts/framework-bundle.mjs",
    "scripts/test-framework-bundle.mjs",
    "scripts/test-aweb-framework-launcher.mjs",
    "scripts/build-aweb-dev-pair.sh",
    "scripts/test-build-aweb-dev-pair.mjs",
    "scripts/install-aweb.sh",
    "cli/go",
    "docs/vectors",
]

# Trees none of these suites reads: release-note entries (Fast repository checks collects them) and the souls'
# knowledge bases. Anything added here must be read by no suite above; a path in no list runs everything.
READ_BY_NONE = ["changelog", "knowledge"]

# A change to how CI runs is checked by every suite.
EVERYTHING = [".github", "scripts/ci_select.py", "scripts/test_ci_select.py"]


def under(path: str, prefixes: list[str]) -> bool:
    return any(path == p or path.startswith(p + "/") for p in prefixes)


def classified(path: str) -> bool:
    return under(path, READ_BY_NONE) or under(path, FRAMEWORK) or under(path, CLIENT_CI)


def runs_everything(paths: list[str]) -> bool:
    return any(under(p, EVERYTHING) or not classified(p) for p in paths)


def client(paths: list[str]) -> list[dict]:
    if not (runs_everything(paths) or any(under(p, CLIENT_CI) for p in paths)):
        return []
    return [
        {"suite": suite, "shard": n, "of": of}
        for suite, of in CLIENT_SHARDS
        for n in range(1, of + 1)
    ]


def framework(paths: list[str]) -> bool:
    return runs_everything(paths) or any(under(p, FRAMEWORK) for p in paths)


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in ("client", "framework"):
        print("usage: ci_select.py client|framework < changed-paths", file=sys.stderr)
        return 2
    paths = [line.strip() for line in sys.stdin if line.strip()]
    if argv[1] == "client":
        print(json.dumps(client(paths), separators=(",", ":")))
    else:
        print("true" if framework(paths) else "false")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

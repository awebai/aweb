#!/usr/bin/env python3
"""Which CI suites a pull request's changes select.

Reads the changed paths, one per line, on standard input (`git diff --name-only --no-renames BASE...HEAD`), and
prints, for `client`, the Client CI shards as a JSON list and, for `framework`, `true` or `false`.

The suite rules are the ones the push runs use (.github/workflows/client.yml's `touches` lists and
framework.yml's `changes` list), and READ_BY_NONE names the trees no suite reads. Two guards run everything: a
change under .github/ or to this selector, and a path no list names, since nothing here can say no suite reads it.
"""

import json
import sys

# Client CI: each suite, its shard count, and the paths it reads (client.yml).
CLIENT_SUITES = [
    (
        "client",
        3,
        [
            "cli/go",
            "server/src",
            "awid/src",
            "key-holder",
            "mailbox-verifier",
            "scripts/test-egress",
            "docs/vectors",
            "test-vectors",
        ],
    ),
    ("awid", 1, ["awid", "docs/vectors", "test-vectors"]),
    (
        "server",
        7,
        [
            "server",
            "awid/src",
            "scripts/test-egress",
            "docs",
            "test-vectors",
            "deploy/team",
            "packages",
        ],
    ),
]

# Framework CI's inputs (framework.yml).
FRAMEWORK = [
    "framework",
    "scripts/framework-bundle.mjs",
    "scripts/test-framework-bundle.mjs",
    "scripts/test-aweb-framework-launcher.mjs",
    "scripts/build-aweb-dev-pair.sh",
    "scripts/test-build-aweb-dev-pair.mjs",
    "scripts/install-aweb.sh",
]

# Trees none of these suites reads: release-note entries (Fast repository checks collects them) and the souls'
# knowledge bases. Anything added here must be read by no suite above; a path in no list runs everything.
READ_BY_NONE = ["changelog", "knowledge"]

# A change to how CI runs is checked by every suite.
EVERYTHING = [".github", "scripts/ci_select.py", "scripts/test_ci_select.py"]


def under(path: str, prefixes: list[str]) -> bool:
    return any(path == p or path.startswith(p + "/") for p in prefixes)


def classified(path: str) -> bool:
    return (
        under(path, READ_BY_NONE)
        or under(path, FRAMEWORK)
        or any(under(path, rule) for _, _, rule in CLIENT_SUITES)
    )


def runs_everything(paths: list[str]) -> bool:
    return any(under(p, EVERYTHING) or not classified(p) for p in paths)


def shards(suite: str, of: int) -> list[dict]:
    return [{"suite": suite, "shard": n, "of": of} for n in range(1, of + 1)]


def client(paths: list[str]) -> list[dict]:
    every = runs_everything(paths)
    return [
        shard
        for suite, of, rule in CLIENT_SUITES
        if every or any(under(p, rule) for p in paths)
        for shard in shards(suite, of)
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

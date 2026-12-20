#!/usr/bin/env python3
"""Two heads that each add a changelog entry must merge without a conflict.

The root .gitattributes gives CHANGELOG.md git's built-in union merge driver.
This check builds a throwaway repository from this checkout's .gitattributes
and CHANGELOG.md, adds a different entry at the top of the Unreleased section
on two branches, merges them, and requires a clean merge that keeps both
entries and every line of the base.

--self-test runs the same merge without the attribute and requires the
conflict, so the check is shown able to fail.
"""

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADING = "## Unreleased\n\n"
ENTRY_A = "- Entry from the first head,\n  over two lines.\n"
ENTRY_B = "- Entry from the second head.\n"


def git(repo, *args, check=True):
    return subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=check",
            "-c",
            "user.email=check@invalid",
            *args,
        ],
        check=check,
        capture_output=True,
        text=True,
    )


def add_entry(repo, entry):
    path = repo / "CHANGELOG.md"
    text = path.read_text()
    if HEADING not in text:
        sys.exit("CHANGELOG.md has no '## Unreleased' section followed by a blank line")
    path.write_text(text.replace(HEADING, HEADING + entry, 1))


def merge_two_entries(attributes):
    with tempfile.TemporaryDirectory(prefix="changelog-merge-") as tmp:
        repo = Path(tmp)
        git(repo, "init", "-q", "-b", "base")
        if attributes is not None:
            (repo / ".gitattributes").write_text(attributes)
        base = (ROOT / "CHANGELOG.md").read_text()
        (repo / "CHANGELOG.md").write_text(base)
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "base")
        for branch, entry in (("first", ENTRY_A), ("second", ENTRY_B)):
            git(repo, "checkout", "-q", "-b", branch, "base")
            add_entry(repo, entry)
            git(repo, "commit", "-q", "-am", branch)
        merged = git(repo, "merge", "--no-edit", "first", check=False)
        return merged.returncode, (repo / "CHANGELOG.md").read_text(), base


def main():
    attributes = (ROOT / ".gitattributes").read_text()
    if "--self-test" in sys.argv[1:]:
        code, _, _ = merge_two_entries(None)
        if code == 0:
            sys.exit(
                "self-test: without the attribute the two entries merged cleanly; the check proves nothing"
            )
        print("self-test: without the attribute the two entries conflict, as expected")
        return
    code, text, base = merge_two_entries(attributes)
    if code != 0:
        sys.exit(
            "two heads that each add a changelog entry conflict: .gitattributes must give /CHANGELOG.md merge=union"
        )
    if ENTRY_A not in text or ENTRY_B not in text:
        sys.exit("the merge dropped an entry:\n" + text[:600])
    head, tail = base.split(HEADING, 1)
    if not (text.startswith(head + HEADING) and text.endswith(tail)):
        sys.exit("the merge changed the base's existing lines")
    print("two heads that each add a changelog entry merge cleanly and keep both")


if __name__ == "__main__":
    main()

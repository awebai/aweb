#!/usr/bin/env python3
"""Give aweb its own copy of every Go package it uses (aweb-adyx.11.8).

Run from the repository root on a clean tree. The script makes the whole
change and stages nothing; rerun on the base commit, it reproduces the head.

1. Copies the packages cmd/aweb shares with cmd/aw, whole and with their
   tests, from cli/go/<path> to cli/go/aweb/<path>. The root package's Go
   files go to cli/go/aweb/. The files copied are the tracked ones.
2. Moves (git mv) the packages only the new version uses into the same tree,
   so Go's internal rule lets them import the copies and keeps cmd/aw out.
3. Rewrites, in import declarations only, every import of a copied or moved
   package in the Go files under cli/go/aweb/.
4. Deepens by one directory each relative path in a Go or TypeScript file
   under cli/go/aweb/ that leaves the tree: a string literal starting with
   "../", or a filepath.Join run of ".." arguments, whose target, resolved
   from the file's original directory, exists in the base outside the
   copied and moved packages. Targets that do not exist (test data such as
   "../escape") and targets inside the tree are left alone.
5. Makes the listed edits outside Go: files that name a moved path, the
   vector inventory's root marker for the moved cmd/aweb consumer, and the
   private-boundary baseline entry for the copied hosted-signup fixture.
6. Gives the copy of run its own entry in the reviewed govulncheck
   exception, which matches traces by package path.

cmd/aw and every other file are left alone.

With --verify BASE, it checks a tree made this way against BASE, line by
line: each file under cli/go/aweb/ has its source's lines, and a line differs
only by an import path moved under aweb/, one added "../" or "..", or a
listed edit; every source file was copied or moved; and outside the tree only
the listed files changed, only by the listed edits.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath

MODULE = "github.com/awebai/aw"
GO = Path("cli/go")
TREE = GO / "aweb"
SCRIPT = Path("scripts/copy-aweb-go-packages.py")
VULN_EXCEPTIONS = Path(".github/go-vulnerability-exceptions.json")

# Shared with cmd/aw: cmd/aweb's closure, plus the test helpers the copies'
# tests import. "" is the module's root package.
COPIED = [
    "",
    "awconfig",
    "awid",
    "chat",
    "run",
    "internal/atomicfile",
    "internal/canonicaljson",
    "internal/crashtest",
    "internal/custodypath",
    "internal/identityutil",
    "internal/manualclock",
    "internal/pathpreflight",
    "internal/releaseversion",
    "internal/signaturewire",
    "internal/streamtest",
    "internal/strictjson",
    "internal/termtext",
    "internal/testcapture",
    "internal/wake",
    "internal/wake/session",
]

# Used only by the new version.
MOVED = [
    "cmd/aweb",
    "cmd/user-paths-seat",
    "internal/channelstdio",
    "internal/idexchange",
    "internal/registrysel",
    "internal/standinghome",
    "internal/standingregistry",
    "internal/standingwake",
]

# Edits outside Go source: (file, old text, new text).
PATH_EDITS = [
    ("candidate-gate/Dockerfile", " ./cmd/aweb \\", " ./aweb/cmd/aweb \\"),
    (
        "candidate-gate/Dockerfile",
        " ./cmd/user-paths-seat",
        " ./aweb/cmd/user-paths-seat",
    ),
    (
        "scripts/check-aweb-channel-stdio-bundle.sh",
        "cli/go/internal/channelstdio",
        "cli/go/aweb/internal/channelstdio",
    ),
    (
        "scripts/check_vector_provenance.py",
        '"cli/go/cmd/aweb/',
        '"cli/go/aweb/cmd/aweb/',
    ),
    (
        "scripts/check_vector_provenance.py",
        '"cli/go/internal/standingwake/',
        '"cli/go/aweb/internal/standingwake/',
    ),
    (
        "scripts/check_vector_provenance.py",
        '\'filepath.Join("..", "..", "..", "..", "docs", "vectors", "standing-integration-codes-',
        '\'filepath.Join("..", "..", "..", "..", "..", "docs", "vectors", "standing-integration-codes-',
    ),
    (
        "scripts/check-private-boundary.py",
        '    "cli/go/awid/onboarding_cli_signup_test.go",\n',
        '    "cli/go/awid/onboarding_cli_signup_test.go",\n'
        '    "cli/go/aweb/awid/onboarding_cli_signup_test.go",\n',
    ),
    (
        "docs/user-path-e2e.md",
        "cli/go/cmd/user-paths-seat",
        "cli/go/aweb/cmd/user-paths-seat",
    ),
    (
        "cli/go/aweb/internal/channelstdio/channel_stdio_bundle.mjs",
        "// cli/go/internal/channelstdio/",
        "// cli/go/aweb/internal/channelstdio/",
    ),
]


def fail(message: str) -> None:
    sys.exit(f"copy-aweb-go-packages: {message}")


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, text=True
    ).stdout


def import_path(package: str) -> str:
    return MODULE + ("/" + package if package else "")


def copied_files(
    source: Path, package: str, names: list[str]
) -> list[tuple[Path, Path]]:
    """(source file, path relative to the package) for a package's own files
    and testdata; nested packages are their own entries, and the root
    package is its Go files only."""
    result = []
    for name in names:
        path = Path(name)
        relative = path.relative_to(source)
        if len(relative.parts) > 1 and relative.parts[0] != "testdata":
            continue
        if not package and path.suffix != ".go":
            continue
        result.append((path, relative))
    return result


def copy_package(package: str) -> int:
    source = GO / package if package else GO
    target = TREE / package if package else TREE
    names = [n for n in git("ls-files", "-z", "--", str(source)).split("\0") if n]
    files = copied_files(source, package, names)
    if not files:
        fail(f"no tracked files in {source}")
    for path, relative in files:
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, destination)
        shutil.copymode(path, destination)
    return len(files)


IMPORT_BLOCK = re.compile(r"^import \(\n(.*?)^\)", re.M | re.S)
IMPORT_LINE = re.compile(r'^import (?:[A-Za-z_.][A-Za-z0-9_]* )?"([^"]+)"', re.M)
SPEC = re.compile(r'"([^"]+)"')


def rewrite_imports(text: str, mapping: dict[str, str]) -> tuple[str, int]:
    changed = 0

    def swap(match: re.Match[str]) -> str:
        nonlocal changed
        path = match.group(1)
        if path in mapping:
            changed += 1
            return match.group(0).replace(f'"{path}"', f'"{mapping[path]}"', 1)
        return match.group(0)

    def block(match: re.Match[str]) -> str:
        body = "\n".join(
            line if line.lstrip().startswith("//") else SPEC.sub(swap, line, count=1)
            for line in match.group(1).split("\n")
        )
        return f"import (\n{body})"

    text = IMPORT_BLOCK.sub(block, text)
    text = IMPORT_LINE.sub(swap, text)
    return text, changed


# A string literal starting with "../", and a run of ".." arguments in a
# filepath.Join call, followed by the next path element (a literal) or the
# end of the call.
UP_LITERAL = re.compile(r'"((?:\.\./)+)([^"/]*)')
UP_ARGUMENTS = re.compile(
    r'(filepath\.Join\((?:[^()"]|"[^"]*"|\([^()]*\))*?)((?:"\.\.",\s*)*"\.\.")(?=(,\s*"([^"]*)")|\s*\))'
)


def leaves_tree(
    original_dir: PurePosixPath, ups: int, first: str, base_paths: set[str]
) -> bool:
    """Whether a relative path from a file's original directory reaches a
    path that exists in the base outside the copied and moved packages."""
    target = PurePosixPath(
        os.path.normpath(original_dir.joinpath(*([".."] * ups), first))
    )
    if target.as_posix().startswith(".."):
        return False
    if target.is_relative_to(GO.as_posix()):
        inside = target.relative_to(GO.as_posix())
        for package in COPIED + MOVED:
            if package and inside.is_relative_to(package):
                return False
    return target.as_posix() in base_paths or target == PurePosixPath(".")


def deepen_paths(
    text: str, original_dir: PurePosixPath, base_paths: set[str]
) -> tuple[str, list[str]]:
    changes: list[str] = []

    def literal(match: re.Match[str]) -> str:
        ups = match.group(1).count("../")
        if not leaves_tree(original_dir, ups, match.group(2), base_paths):
            return match.group(0)
        changes.append(match.group(0))
        return '"../' + match.group(1) + match.group(2)

    def arguments(match: re.Match[str]) -> str:
        call, run = match.group(1), match.group(2)
        ups = run.count('".."')
        first = match.group(4) or ""
        if not leaves_tree(original_dir, ups, first, base_paths):
            return match.group(0)
        changes.append(run)
        separator = re.search(r'",(\s*)"', run)
        return call + '"..",' + (separator.group(1) if separator else " ") + run

    text = UP_LITERAL.sub(literal, text)
    text = UP_ARGUMENTS.sub(arguments, text)
    return text, changes


def import_specs(text: str) -> list[str]:
    specs = [m.group(1) for m in IMPORT_LINE.finditer(text)]
    for block in IMPORT_BLOCK.finditer(text):
        for line in block.group(1).split("\n"):
            if not line.lstrip().startswith("//") and (spec := SPEC.search(line)):
                specs.append(spec.group(1))
    return specs


def replace_exactly(path: Path, old: str, new: str) -> int:
    text = path.read_text()
    found = text.count(old)
    if found == 0:
        fail(f"{path}: expected at least one {old!r}")
    path.write_text(text.replace(old, new))
    return found


def add_vuln_trace() -> int:
    original = VULN_EXCEPTIONS.read_text()
    document = json.loads(original)
    if json.dumps(document, indent=2) + "\n" != original:
        fail(f"{VULN_EXCEPTIONS} is not in json.dumps(indent=2) form")
    added = 0
    old = import_path("run")
    for risk in document["accepted_risks"]:
        copies = []
        for trace in risk.get("allowed_project_traces", []):
            if any(step["package"] == old for step in trace):
                copies.append(
                    [
                        {**step, "package": import_path("aweb/run")}
                        if step["package"] == old
                        else step
                        for step in trace
                    ]
                )
        risk["allowed_project_traces"] = risk.get("allowed_project_traces", []) + copies
        added += len(copies)
    if added == 0:
        fail(f"{VULN_EXCEPTIONS}: no trace through {old}")
    VULN_EXCEPTIONS.write_text(json.dumps(document, indent=2) + "\n")
    return added


def base_paths(base: str) -> set[str]:
    """Every tracked file and directory in BASE."""
    paths: set[str] = set()
    for name in git("ls-tree", "-r", "--name-only", base).splitlines():
        path = PurePosixPath(name)
        paths.add(path.as_posix())
        paths.update(
            parent.as_posix() for parent in path.parents if parent.as_posix() != "."
        )
    return paths


def main() -> None:
    if not (GO / "go.mod").is_file():
        fail("run from the repository root")
    if TREE.exists():
        fail(f"{TREE} already exists; run on a tree without it")
    if git("status", "--porcelain"):
        fail("the working tree is not clean")
    existing = base_paths("HEAD")

    for package in COPIED:
        source = GO / package if package else GO
        target = TREE / package if package else TREE
        print(f"copy   {source} -> {target}: {copy_package(package)} files")

    for package in MOVED:
        (TREE / package).parent.mkdir(parents=True, exist_ok=True)
        git("mv", str(GO / package), str(TREE / package))
        print(f"move   {GO / package} -> {TREE / package}")

    mapping = {
        import_path(p): import_path("aweb/" + p if p else "aweb")
        for p in COPIED + MOVED
    }
    files = rewritten = 0
    for path in sorted(TREE.rglob("*.go")):
        text, changed = rewrite_imports(path.read_text(), mapping)
        if changed:
            path.write_text(text)
            files += 1
            rewritten += changed
    print(f"import {rewritten} import specs rewritten in {files} files")

    for path in sorted(p for p in TREE.rglob("*") if p.suffix in {".go", ".ts"}):
        original_dir = (
            PurePosixPath(GO.as_posix()) / path.parent.relative_to(TREE).as_posix()
        )
        text, changes = deepen_paths(path.read_text(), original_dir, existing)
        if changes:
            path.write_text(text)
            print(f"depth  {path}: {len(changes)} ({', '.join(sorted(set(changes)))})")

    for name, old, new in PATH_EDITS:
        found = replace_exactly(Path(name), old, new)
        print(f"edit   {name}: {old.strip()} -> {new.strip()} ({found})")

    print(
        f"vuln   {VULN_EXCEPTIONS}: {add_vuln_trace()} trace(s) through {import_path('aweb/run')}"
    )


def show(base: str, path: Path) -> bytes | None:
    result = subprocess.run(
        ["git", "show", f"{base}:{path.as_posix()}"], capture_output=True
    )
    return result.stdout if result.returncode == 0 else None


IMPORT_SPEC_LINE = re.compile(
    r'^\s*(?:import\s+)?(?:[A-Za-z_.][A-Za-z0-9_]*\s+)?"github\.com/awebai/aw(?:/[^"]*)?"\s*(?://.*)?$'
)


def moved_import(old: str) -> str:
    if f'"{MODULE}"' in old:
        return old.replace(f'"{MODULE}"', f'"{MODULE}/aweb"', 1)
    return old.replace(f'"{MODULE}/', f'"{MODULE}/aweb/', 1)


def one_more_up(old: str, new: str) -> bool:
    """new is old with one "../" added before an existing "../", or one ".."
    argument added before an existing ".." argument."""
    for index in range(len(old) + 1):
        if old.startswith("../", index) and new == old[:index] + "../" + old[index:]:
            return True
        if old.startswith('".."', index):
            added = re.match(r'"\.\.",\s*', new[index:])
            if added and new == old[:index] + added.group(0) + old[index:]:
                return True
    return False


def line_change_allowed(old: str, new: str, edits: list[tuple[str, str]]) -> bool:
    if IMPORT_SPEC_LINE.match(old) and new == moved_import(old):
        return True
    if one_more_up(old, new):
        return True
    for before, after in edits:
        if before in old and old.replace(before, after) == new:
            return True
    return False


def compare_lines(
    label: str,
    old: bytes,
    new: bytes,
    edits: list[tuple[str, str]],
    problems: list[str],
) -> None:
    old_lines = old.decode().split("\n")
    new_lines = new.decode().split("\n")
    # A listed edit may add whole lines; compare with those applied first.
    for before, after in edits:
        if before.endswith("\n") and before in old.decode():
            old_lines = old.decode().replace(before, after).split("\n")
    if len(old_lines) != len(new_lines):
        problems.append(
            f"{label}: line count changed ({len(old_lines)} -> {len(new_lines)})"
        )
        return
    for number, (a, b) in enumerate(zip(old_lines, new_lines), 1):
        if a != b and not line_change_allowed(a, b, edits):
            problems.append(
                f"{label}:{number}: unexpected change\n    - {a}\n    + {b}"
            )


def verify(base: str) -> None:
    problems: list[str] = []
    edits_for = lambda path: [(o, n) for name, o, n in PATH_EDITS if Path(name) == path]
    checked = 0
    for path in sorted(p for p in TREE.rglob("*") if p.is_file()):
        relative = path.relative_to(TREE)
        source = show(base, GO / relative)
        if source is None:
            problems.append(f"{path}: no source {GO / relative} at {base}")
            continue
        compare_lines(str(path), source, path.read_bytes(), edits_for(path), problems)
        checked += 1
        if path.suffix == ".go":
            for spec in import_specs(path.read_text()):
                if (spec == MODULE or spec.startswith(MODULE + "/")) and not (
                    spec == f"{MODULE}/aweb" or spec.startswith(f"{MODULE}/aweb/")
                ):
                    problems.append(f"{path}: imports {spec}, outside aweb's tree")

    for package in COPIED:
        source = GO / package if package else GO
        names = git(
            "ls-tree", "-r", "--name-only", base, "--", str(source)
        ).splitlines()
        for name, relative in copied_files(source, package, names):
            target = (TREE / package if package else TREE) / relative
            if not target.is_file():
                problems.append(f"{name}: not copied to {target}")
            if not Path(name).is_file():
                problems.append(f"{name}: source removed")
    for package in MOVED:
        if (GO / package).exists():
            problems.append(f"{GO / package}: still present after the move")
        for name in git(
            "ls-tree", "-r", "--name-only", base, "--", str(GO / package)
        ).splitlines():
            if not (TREE / Path(name).relative_to(GO)).is_file():
                problems.append(f"{name}: not moved")

    listed = {
        Path(name) for name, _, _ in PATH_EDITS if not Path(name).is_relative_to(TREE)
    }
    moved = [GO / package for package in MOVED]
    for line in git("diff", "--name-only", base, "--", ".", f":!{TREE}").splitlines():
        name = Path(line)
        if name in listed | {VULN_EXCEPTIONS, SCRIPT} or any(
            name.is_relative_to(m) for m in moved
        ):
            continue
        problems.append(f"{name}: changed outside {TREE} and not listed")
    for name in sorted(listed):
        compare_lines(
            str(name),
            show(base, name) or b"",
            name.read_bytes(),
            edits_for(name),
            problems,
        )
    document = json.loads(VULN_EXCEPTIONS.read_text())
    for risk in document["accepted_risks"]:
        risk["allowed_project_traces"] = [
            trace
            for trace in risk.get("allowed_project_traces", [])
            if not any(step["package"] == import_path("aweb/run") for step in trace)
        ]
    if (json.dumps(document, indent=2) + "\n").encode() != show(base, VULN_EXCEPTIONS):
        problems.append(
            f"{VULN_EXCEPTIONS}: differs from {base} beyond the added trace"
        )

    for problem in problems:
        print(problem)
    print(
        f"verified {checked} files under {TREE} against {base}; {len(problems)} problem(s)"
    )
    if problems:
        sys.exit(1)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--verify":
        verify(sys.argv[2])
    elif len(sys.argv) == 1:
        main()
    else:
        fail("usage: copy-aweb-go-packages.py [--verify BASE]")

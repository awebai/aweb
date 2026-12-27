"""Each parallel worker's runtime tree holds every file the tests read from it.

Under xdist a test that reads `runtime_repo(...)` reads a worker's private copy,
made by tests/js_runtime_tree.py from PACKAGES and FILES. A path consumed from
that copy but missing from the lists is absent on every worker, so the test
fails only in parallel runs.
"""

from __future__ import annotations

import ast
from pathlib import Path

from tests.js_runtime_tree import FILES, PACKAGES

TESTS = Path(__file__).resolve().parent
SOURCE = TESTS.parents[1]


def _runtime_names(tree: ast.Module) -> set[str]:
    """Module names bound to runtime_repo(...)."""
    names = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Call)
            and getattr(node.value.func, "id", None) == "runtime_repo"
        ):
            names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
    return names


def _consumed_paths() -> dict[str, str]:
    """Each literal `RUNTIME / "path"` read from a worker tree, with its test file."""
    consumed = {}
    for path in sorted(TESTS.glob("*.py")):
        tree = ast.parse(path.read_text(), filename=str(path))
        names = _runtime_names(tree)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.BinOp)
                and isinstance(node.op, ast.Div)
                and isinstance(node.left, ast.Name)
                and node.left.id in names
                and isinstance(node.right, ast.Constant)
                and isinstance(node.right.value, str)
            ):
                consumed.setdefault(node.right.value, path.name)
    return consumed


def _copied(relative: str) -> bool:
    return relative in FILES or any(
        relative == package or relative.startswith(package + "/")
        for package in PACKAGES
    )


def test_the_scan_finds_the_runtime_reads():
    # A scan that found nothing would pass the check below vacuously.
    consumed = _consumed_paths()
    assert "packages/channel/dist/index.js" in consumed
    assert "cli/go/internal/wake/channel_core_runner_bundle.mjs" in consumed


def test_every_path_read_from_a_worker_tree_is_copied_into_it():
    missing = {
        relative: test
        for relative, test in _consumed_paths().items()
        if not _copied(relative)
    }
    assert missing == {}, f"read from the worker tree but not copied: {missing}"


def test_every_copied_file_exists_in_the_source():
    assert [name for name in FILES if not (SOURCE / name).is_file()] == []

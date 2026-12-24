"""Shared setup for host test fixtures."""

from pathlib import Path
import os
import subprocess


def fixture_env(env: dict[str, str] | None = None) -> dict[str, str]:
    """Keep tool/service settings, but give fixture Python its own defaults."""
    environment = dict(os.environ if env is None else env)
    for name in (
        "PYTHONPYCACHEPREFIX",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONPATH",
        "PYTHONSTARTUP",
    ):
        environment.pop(name, None)
    return environment


def run_fixture(*args, env=None, **kwargs):
    """Run a host fixture command without the caller's Python configuration."""
    return subprocess.run(*args, env=fixture_env(env), **kwargs)


def init_fixture_repo(root: Path) -> None:
    """Initialize a fixture whose Python imports cannot dirty the checkout."""
    run_fixture(
        ["git", "init", "-qb", "main", str(root)],
        check=True,
        capture_output=True,
        text=True,
    )
    # A commit starts git's maintenance in the background, which still writes to
    # .git while a test removes its temporary directory.
    run_fixture(
        ["git", "-C", str(root), "config", "maintenance.auto", "false"], check=True
    )
    ignore = root / ".gitignore"
    existing = ignore.read_text() if ignore.exists() else ""
    ignore.write_text(
        existing
        + ("\n" if existing and not existing.endswith("\n") else "")
        + "__pycache__/\n"
    )


def candidate_stage_selection(root: Path) -> str:
    """Run the real ledger selection in a fixture without starting a gate."""
    gate = (root / "scripts/candidate-docker-gate.sh").read_text()
    recorded = gate.index("\nrecorded() {\n")
    # recorded() is inside the export conditional. Keep both its arms and fi.
    start = gate.rindex('\nif [[ -n "$server_image_out" ]]; then\n', 0, recorded)
    end = gate.index("\nrun_candidate() {\n", recorded)
    return (
        'server_image_out=""\nLEDGER_LOGS="$(dirname "$LEDGER")/ledger-logs"\n'
        + gate[start:end]
    )

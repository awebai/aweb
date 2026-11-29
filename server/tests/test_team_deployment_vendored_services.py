"""deploy/team/services holds the apps' own Compose services, pinned per file.

Each file sources.json lists is the exact bytes of its source repository's file
at the recorded commit: its git blob equals the recorded one.
"""

import hashlib
import json
from pathlib import Path

SERVICES = Path(__file__).resolve().parents[2] / "deploy" / "team" / "services"


def git_blob(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def mismatches(directory: Path) -> list[str]:
    sources = json.loads((directory / "sources.json").read_text(encoding="utf-8"))
    return [
        name
        for name, source in sorted(sources.items())
        if git_blob((directory / name).read_bytes()) != source["blob"]
    ]


def test_each_vendored_service_is_the_recorded_blob():
    sources = json.loads((SERVICES / "sources.json").read_text(encoding="utf-8"))
    assert set(sources) == {"compose.secrets.yaml", "compose.logs.yaml"}
    assert mismatches(SERVICES) == []


def test_a_changed_byte_is_a_mismatch(tmp_path):
    for path in SERVICES.iterdir():
        (tmp_path / path.name).write_bytes(path.read_bytes())
    changed = tmp_path / "compose.secrets.yaml"
    data = bytearray(changed.read_bytes())
    data[-1] ^= 1
    changed.write_bytes(bytes(data))
    assert mismatches(tmp_path) == ["compose.secrets.yaml"]

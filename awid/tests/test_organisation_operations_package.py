"""The operation catalogue as the built awid-service distributions ship it.

Builds the wheel from the source tree, the sdist, and a wheel from that sdist
alone; each wheel is unpacked into an empty directory and imported by an
isolated interpreter whose working directory is outside the checkout, so the
repository cannot answer for it. The catalogue module reads only its own
package resource, and refuses when that resource is missing or changed.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

AWID_ROOT = Path(__file__).resolve().parents[1]
AUTHORITY = (
    Path(__file__).resolve().parents[2]
    / "docs"
    / "vectors"
    / "organisation-operations-v1.json"
)
RESOURCE = "awid/data/organisation-operations-v1.json"
MODULE = "awid/organisation_operations.py"

PROBE = """
import json, sys
sys.path.insert(0, sys.argv[1])
try:
    import awid.organisation_operations as ops
except Exception as exc:
    print(json.dumps({"refused": type(exc).__name__, "code": getattr(exc, "code", None)}))
    raise SystemExit(0)
from importlib.resources import files
print(json.dumps({
    "module": ops.__file__,
    "edition": ops.EDITION,
    "sha256": ops.SHA256,
    "members": {m.name: m.value for m in ops.Operation},
    "resource": (files("awid") / "data" / "organisation-operations-v1.json").read_bytes().hex(),
    "loaded": sorted(name for name in sys.modules if name == "awid" or name.startswith("awid.")),
}))
"""


def _uv() -> str:
    uv = shutil.which("uv")
    if uv is None:
        pytest.skip("uv is required to build the awid-service distributions")
    return uv


def _build(uv: str, *args: str) -> None:
    subprocess.run(
        [uv, "build", *args],
        cwd=AWID_ROOT,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def _one(directory: Path, pattern: str) -> Path:
    (found,) = directory.glob(pattern)
    return found


def _probe(site: Path, cwd: Path) -> dict:
    result = subprocess.run(
        [sys.executable, "-I", "-c", PROBE, str(site)],
        cwd=cwd,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return json.loads(result.stdout)


@pytest.fixture(scope="module")
def distributions(tmp_path_factory):
    uv = _uv()
    out = tmp_path_factory.mktemp("dist")
    _build(uv, "--wheel", "--out-dir", str(out / "wheel"))
    _build(uv, "--sdist", "--out-dir", str(out / "sdist"))
    sdist = _one(out / "sdist", "awid_service-*.tar.gz")
    _build(uv, "--wheel", str(sdist), "--out-dir", str(out / "wheel-from-sdist"))
    return {
        "wheel": _one(out / "wheel", "awid_service-*.whl"),
        "sdist": sdist,
        "wheel-from-sdist": _one(out / "wheel-from-sdist", "awid_service-*.whl"),
    }


def test_sdist_carries_the_resource_and_its_reader(distributions):
    authority = AUTHORITY.read_bytes()
    with tarfile.open(distributions["sdist"]) as sdist:
        members = {
            member.name.split("/", 1)[1]: member for member in sdist.getmembers()
        }
        resource = members[f"src/{RESOURCE}"]
        assert resource.isfile()
        packed = sdist.extractfile(resource)
        assert packed is not None and packed.read() == authority
        assert members[f"src/{MODULE}"].isfile()
        assert not any("docs/vectors/" in name for name in members)


@pytest.mark.parametrize("kind", ["wheel", "wheel-from-sdist"])
def test_installed_wheel_answers_from_its_own_resource(distributions, kind, tmp_path):
    authority = AUTHORITY.read_bytes()
    site, outside = tmp_path / "site", tmp_path / "elsewhere"
    outside.mkdir()
    with zipfile.ZipFile(distributions[kind]) as wheel:
        assert wheel.read(RESOURCE) == authority
        assert not any("docs/vectors/" in name for name in wheel.namelist())
        wheel.extractall(site)

    answer = _probe(site, outside)

    assert Path(answer["module"]).resolve() == (site / MODULE).resolve()
    assert bytes.fromhex(answer["resource"]) == authority
    assert answer["edition"] == json.loads(authority)["v"] == 1
    assert answer["sha256"] == hashlib.sha256(authority).hexdigest()
    assert len(authority) == 180
    assert answer["members"] == {
        "AGENTS_CREATE": "agents.create",
        "TEAMS_CREATE": "teams.create",
        "TEAMS_DELETE": "teams.delete",
        "TEAMS_ROTATE": "teams.rotate",
        "TEAMS_VISIBILITY": "teams.visibility",
        "MEMBERS_ADMIT": "members.admit",
        "MEMBERS_REMOVE": "members.remove",
        "ADMINS_ADMIT": "admins.admit",
        "ADMINS_REMOVE": "admins.remove",
        "IDS_REVOKE": "ids.revoke",
    }
    assert answer["loaded"] == ["awid", "awid.organisation_operations"]


@pytest.mark.parametrize(
    "damage",
    [
        pytest.param(lambda resource: resource.unlink(), id="missing"),
        pytest.param(
            lambda resource: resource.write_bytes(resource.read_bytes()[:-1]),
            id="no-lf",
        ),
        pytest.param(
            lambda resource: resource.write_bytes(
                resource.read_bytes().replace(b'"teams.rotate",', b"")
            ),
            id="name-deleted",
        ),
    ],
)
def test_installed_wheel_refuses_a_damaged_resource(distributions, damage, tmp_path):
    site, outside = tmp_path / "site", tmp_path / "elsewhere"
    outside.mkdir()
    with zipfile.ZipFile(distributions["wheel"]) as wheel:
        wheel.extractall(site)
    damage(site / RESOURCE)

    answer = _probe(site, outside)

    assert answer == {
        "refused": "OperationCatalogueUnavailable",
        "code": "operation_catalogue_unavailable",
    }

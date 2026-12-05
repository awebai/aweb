"""The operation catalogue as the built awid-service distributions ship it.

Builds the wheel from the source tree, the sdist, and a wheel from that sdist
alone; each wheel is unpacked into an empty directory and imported by an
isolated interpreter whose working directory is outside the checkout, so the
repository cannot answer for it. The catalogue module reads only its own
package resource, and refuses when that resource is missing or changed.

The installed wheel is also typed (PEP 561): strict mypy, run against an
environment holding only that wheel, knows the catalogue's members and the
typed surfaces consumers call, and refuses a misspelt member and wrong
argument and result types.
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


TYPED_PROBES = {
    "catalogue.py": """
from awid.organisation_operations import (
    EDITION, SHA256, Operation, OperationCatalogueUnavailable, read_operations,
)

rotate: Operation = Operation.TEAMS_ROTATE
from_value: Operation = Operation("teams.rotate")
value: str = Operation.TEAMS_ROTATE.value
edition: int = EDITION
digest: str = SHA256
names: tuple[str, ...] = read_operations(b"")
code: str = OperationCatalogueUnavailable.code
""",
    "controllers.py": """
from awid.controller_signing import (
    ControllerDescriptor,
    ControllerObjectRequest,
    ControllerRequest,
    ControllerSigner,
    ControllerSigningContext,
)
from awid.signing import canonical_json_bytes, sign_bytes


def signer(context: ControllerSigningContext, seed: bytes) -> tuple[str, bytes]:
    return "did:key:z", sign_bytes(key=seed, payload=context.signing_bytes())


def team_read(domain: str, team: str) -> ControllerRequest:
    return ControllerRequest("team_read", domain, {"name": team})


def named(domain: str, parameters: dict[str, str]) -> ControllerRequest:
    return ControllerRequest("team_read", domain, parameters)
""",
}
TYPED_REFUSALS = {
    "misspelt.py": (
        "from awid.organisation_operations import Operation\n"
        "rotate = Operation.TEAMS_ROTAT\n",
        ['"type[Operation]" has no attribute "TEAMS_ROTAT"'],
    ),
    "wrong_types.py": (
        "from awid.controller_signing import ControllerRequest, ControllerSigningContext\n"
        'request = ControllerRequest("team_read", "example.com", ["name"])\n'
        "def text(context: ControllerSigningContext) -> str:\n"
        "    return context.signing_bytes()\n",
        ['Argument 3 to "ControllerRequest" has incompatible type', "[return-value]"],
    ),
    "non_dict_mapping.py": (
        "from types import MappingProxyType\n"
        "from awid.controller_signing import ControllerRequest\n"
        'parameters = MappingProxyType({"name": "crew"})\n'
        'request = ControllerRequest("team_read", "example.com", parameters)\n',
        [
            'Argument 3 to "ControllerRequest" has incompatible type "MappingProxyType[str, str]"; expected "dict[str, Any]"'
        ],
    ),
}
MYPY_IN_ENV = """
import subprocess, sys
result = subprocess.run(
    [sys.argv[1], "-m", "mypy", "--strict", "--no-incremental",
     "--python-executable", sys.executable, sys.argv[2]],
    capture_output=True, text=True,
)
sys.stdout.write(result.stdout + result.stderr)
raise SystemExit(result.returncode)
"""


def _strict_mypy(uv: str, wheel: Path, probe: Path) -> subprocess.CompletedProcess:
    """Strict mypy from this checkout's dev environment, over ``probe``, against an
    isolated environment that holds ``wheel`` installed and nothing of the checkout."""
    return subprocess.run(
        [
            uv,
            "run",
            "--isolated",
            "--no-project",
            "--with",
            str(wheel),
            "python",
            "-I",
            "-c",
            MYPY_IN_ENV,
            sys.executable,
            str(probe),
        ],
        cwd=probe.parent,
        capture_output=True,
        text=True,
    )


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


@pytest.mark.parametrize("kind", ["wheel", "wheel-from-sdist"])
def test_installed_wheel_is_typed_for_strict_consumers(distributions, kind, tmp_path):
    stub = (AWID_ROOT / "src" / "awid" / "organisation_operations.pyi").read_bytes()
    with zipfile.ZipFile(distributions[kind]) as wheel:
        assert wheel.read("awid/py.typed") == b""
        assert wheel.read("awid/organisation_operations.pyi") == stub
    with tarfile.open(distributions["sdist"]) as sdist:
        packed = {
            member.name.split("/", 1)[1]: sdist.extractfile(member)
            for member in sdist.getmembers()
            if member.isfile()
        }
        assert packed["src/awid/py.typed"].read() == b""
        assert packed["src/awid/organisation_operations.pyi"].read() == stub
    uv = _uv()
    for name, source in TYPED_PROBES.items():
        probe = tmp_path / name
        probe.write_text(source)
        result = _strict_mypy(uv, distributions[kind], probe)
        assert result.returncode == 0, result.stdout + result.stderr
        assert "Success: no issues found" in result.stdout
    for name, (source, refusals) in TYPED_REFUSALS.items():
        probe = tmp_path / name
        probe.write_text(source)
        result = _strict_mypy(uv, distributions[kind], probe)
        assert result.returncode == 1, result.stdout + result.stderr
        for refusal in refusals:
            assert refusal in result.stdout, result.stdout

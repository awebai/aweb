"""Packaging + final-schema assertions for the canonical aweb migration set.

The schema is one initial migration, `001_initial.sql`, applied to a new
database. Later product migrations are ordered forward files after it.
"""

from importlib.resources import files
from pathlib import Path
import shutil
import subprocess
import tarfile
import tomllib
import zipfile

import pytest
from pgdbm.errors import QueryError
from packaging.requirements import Requirement
from packaging.version import Version
from member_rows import member_name_prefix


AWEB_MIGRATIONS = files("aweb") / "migrations" / "aweb"
AWID_ENCRYPTION_KEY_API_VERSION = Version("0.5.9")
MCP_FASTMCP_API_VERSION = Version("1.26.0")
MCP_INCOMPATIBLE_API_VERSION = Version("2.0.0")


def test_migrations_and_reserved_app_ids_are_packaged():
    package_root = files("aweb")

    assert (AWEB_MIGRATIONS / "001_initial.sql").is_file()

    packaged_reserved = package_root / "data" / "reserved-app-ids-v1.json"
    source_reserved = (
        Path(__file__).resolve().parents[2]
        / "test-vectors"
        / "reserved-app-ids-v1.json"
    )
    assert packaged_reserved.is_file()
    assert packaged_reserved.read_text() == source_reserved.read_text()


def test_server_distributions_ship_reserved_app_ids_without_vector_copies(tmp_path):
    uv = shutil.which("uv")
    if uv is None:
        pytest.skip("uv is required to build the wheel for package-data inspection")

    server_root = Path(__file__).resolve().parents[1]
    subprocess.run(
        [uv, "build", "--out-dir", str(tmp_path)],
        cwd=server_root,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    wheels = list(tmp_path.glob("aweb-*.whl"))
    assert wheels
    with zipfile.ZipFile(wheels[0]) as wheel:
        names = wheel.namelist()
        assert "aweb/data/reserved-app-ids-v1.json" in names
        assert "aweb/migrations/__init__.py" in names
        for attachment_path in (
            "inbound_modes.py",
            "attachments.py",
            "attachment_service.py",
            "audit.py",
            "identity_binding.py",
            "human_kind.py",
            "human_kind_revalidation.py",
            "migrations/aweb/001_initial.sql",
        ):
            assert f"aweb/{attachment_path}" in names
        assert not any(
            "/docs/vectors/" in name or name.startswith("docs/vectors/")
            for name in names
        )

    sdists = list(tmp_path.glob("aweb-*.tar.gz"))
    assert sdists
    with tarfile.open(sdists[0]) as sdist:
        names = sdist.getnames()
        assert any(
            name.endswith("/src/aweb/data/reserved-app-ids-v1.json") for name in names
        )
        assert any(name.endswith("/src/aweb/migrations/__init__.py") for name in names)
        for attachment_path in (
            "inbound_modes.py",
            "attachments.py",
            "attachment_service.py",
            "audit.py",
            "identity_binding.py",
            "human_kind.py",
            "human_kind_revalidation.py",
            "migrations/aweb/001_initial.sql",
        ):
            assert any(name.endswith(f"/src/aweb/{attachment_path}") for name in names)
        assert not any("/docs/vectors/" in name for name in names)


def test_awid_service_floor_covers_encryption_key_api():
    """aapv requires awid.e2ee_keys, introduced with awid-service 0.5.9."""
    pyproject = tomllib.loads(
        (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text()
    )
    dependencies = pyproject["project"]["dependencies"]
    parsed_requirements = [Requirement(dep) for dep in dependencies]
    awid_req = next(
        (req for req in parsed_requirements if req.name == "awid-service"), None
    )
    assert awid_req is not None
    lower_bounds = [
        Version(specifier.version)
        for specifier in awid_req.specifier
        if specifier.operator in {">=", "==", "~="}
    ]
    assert lower_bounds
    assert max(lower_bounds) >= AWID_ENCRYPTION_KEY_API_VERSION


def test_mcp_dependency_excludes_api_incompatible_v2():
    pyproject = tomllib.loads(
        (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text()
    )
    dependencies = pyproject["project"]["dependencies"]
    mcp_req = next(
        Requirement(dep) for dep in dependencies if Requirement(dep).name == "mcp"
    )

    assert MCP_FASTMCP_API_VERSION in mcp_req.specifier
    assert MCP_INCOMPATIBLE_API_VERSION not in mcp_req.specifier


# The migration files this line ships. pgdbm keys its receipts by file name,
# so a shipped file is never renamed, removed or reordered.
SHIPPED_MIGRATIONS = ("001_initial.sql",)


def test_shipped_migrations_stay_and_new_ones_only_append():
    """New product schema changes are forward migrations after the shipped
    chain, never edits or insertions into it."""
    sql_files = sorted(
        p.name for p in AWEB_MIGRATIONS.iterdir() if p.name.endswith(".sql")
    )
    assert sql_files[: len(SHIPPED_MIGRATIONS)] == list(SHIPPED_MIGRATIONS)
    assert all(
        name > SHIPPED_MIGRATIONS[-1] for name in sql_files[len(SHIPPED_MIGRATIONS) :]
    )


@pytest.mark.asyncio
async def test_agents_table_accepts_only_the_known_inbound_modes(aweb_cloud_db):
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, namespace, team_name, team_did_key)
        VALUES ('backend:acme.com', 'acme.com', 'Backend', 'did:key:team')
        """
    )
    await aweb_cloud_db.aweb_db.execute(
        """
        INSERT INTO {{tables.agents}} (team_id, did_key, did_aw, address, alias, identity_scope, inbound_mode, name_prefix)
        VALUES ('backend:acme.com', 'did:key:alice', 'did:aw:alice', 'acme.com/alice', 'alice', 'global', 'team_and_contacts', $1)
        """,
        member_name_prefix("alice"),
    )

    await aweb_cloud_db.aweb_db.execute(
        "UPDATE {{tables.agents}} SET inbound_mode = 'contacts_only' WHERE alias = 'alice'"
    )
    with pytest.raises(QueryError):
        await aweb_cloud_db.aweb_db.execute(
            "UPDATE {{tables.agents}} SET inbound_mode = 'unknown' WHERE alias = 'alice'"
        )
    column = await aweb_cloud_db.aweb_db.fetch_one(
        """SELECT a.attnotnull, pg_get_expr(d.adbin, d.adrelid) AS mode_default
           FROM pg_attribute a LEFT JOIN pg_attrdef d
             ON d.adrelid = a.attrelid AND d.adnum = a.attnum
           WHERE a.attrelid = '{{tables.agents}}'::regclass
             AND a.attname = 'inbound_mode'"""
    )
    assert dict(column) == {"attnotnull": True, "mode_default": None}

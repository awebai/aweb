"""Team roles through real HTTP: the size limit and version allocation of the
roles document."""

from __future__ import annotations

import json

import pytest

from aweb.coordination.team_documents import MAX_TEAM_DOCUMENT_BYTES
from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401
from test_operator_audit_http import _request

__all__ = ["privacy_app"]


@pytest.mark.asyncio
async def test_a_team_roles_document_over_the_limit_is_refused(privacy_app):
    env = privacy_app
    oversized_roles = {
        "bundle": {
            "roles": {
                "dev": {"title": "dev", "playbook_md": "a" * MAX_TEAM_DOCUMENT_BYTES}
            }
        }
    }
    refused = await _request(env, "POST", "/v1/roles", oversized_roles)
    assert refused.status_code == 413, refused.text
    assert await env.db.fetch_value("SELECT count(*) FROM {{tables.team_roles}}") == 0


@pytest.mark.asyncio
async def test_concurrent_roles_creation_allocates_distinct_versions(
    privacy_app,
):  # noqa: F811
    import asyncio

    from aweb.coordination.routes.team_roles import create_team_roles_version

    env = privacy_app
    table = "{{tables.team_roles}}"
    # Each INSERT has already selected MAX(version) when this trigger pauses
    # it. Without the per-team lock, concurrent writers select the same value.
    await env.db.execute("""
        CREATE FUNCTION {{tables.delay_team_document_insert}}() RETURNS trigger
        LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.15); RETURN NEW; END $$
    """)
    await env.db.execute(
        f"CREATE TRIGGER delay_team_document_insert BEFORE INSERT ON {table} "
        "FOR EACH ROW EXECUTE FUNCTION {{tables.delay_team_document_insert}}()"
    )

    async def create(index):
        args = dict(team_id=TEAM, created_by_alias="alice")
        return await create_team_roles_version(
            env.db, base_roles_id=None, bundle={"roles": {}, "adapters": {}}, **args
        )

    outcomes = await asyncio.gather(
        *(create(i) for i in range(3)), return_exceptions=True
    )
    assert not [r for r in outcomes if isinstance(r, BaseException)], outcomes
    assert sorted(r.version for r in outcomes) == [1, 2, 3]
    assert (
        await env.db.fetch_value(f"SELECT count(*) FROM {table} WHERE team_id=$1", TEAM)
        == 3
    )


async def _versions(env, kind):
    table = "{{tables.team_" + kind + "}}"
    return await env.db.fetch_value(
        f"SELECT count(*) FROM {table} WHERE team_id=$1", TEAM
    )


@pytest.mark.asyncio
async def test_a_new_team_reads_an_empty_stored_roles_bundle(privacy_app):
    env = privacy_app
    assert await _versions(env, "roles") == 0

    active = await _request(env, "GET", "/v1/roles/active")

    assert active.status_code == 200, active.text
    assert active.json()["roles"] == {}
    rows = await env.db.fetch_all(
        "SELECT id, is_active, bundle_json FROM {{tables.team_roles}} WHERE team_id=$1",
        TEAM,
    )
    assert len(rows) == 1 and rows[0]["is_active"]
    bundle = rows[0]["bundle_json"]
    bundle = json.loads(bundle) if isinstance(bundle, str) else bundle
    assert bundle == {"roles": {}, "adapters": {}}
    assert active.json()["team_roles_id"] == str(rows[0]["id"])


@pytest.mark.asyncio
async def test_team_roles_routes_carry_the_ids_the_cli_reads(privacy_app):
    env = privacy_app
    first = (await _request(env, "GET", "/v1/roles/active")).json()
    assert first["active_team_roles_id"] == first["team_roles_id"]
    bundle = {
        "roles": {"developer": {"title": "Developer", "playbook_md": "Ship code"}},
        "adapters": {},
    }

    created = await _request(
        env,
        "POST",
        "/v1/roles",
        {"bundle": bundle, "base_team_roles_id": first["team_roles_id"]},
    )
    assert created.status_code == 200, created.text
    new_id = created.json()["team_roles_id"]
    activated = await _request(env, "POST", f"/v1/roles/{new_id}/activate")
    assert activated.status_code == 200, activated.text
    assert activated.json()["active_team_roles_id"] == new_id

    before = await _versions(env, "roles")
    stale = await _request(
        env,
        "POST",
        "/v1/roles",
        {"bundle": bundle, "base_team_roles_id": first["team_roles_id"]},
    )
    assert stale.status_code == 409, stale.text
    assert await _versions(env, "roles") == before

    active = (await _request(env, "GET", "/v1/roles/active?role_name=developer")).json()
    assert active["team_roles_id"] == active["active_team_roles_id"] == new_id
    assert active["selected_role"]["role_name"] == "developer"
    history = (await _request(env, "GET", "/v1/roles/history")).json()
    assert {v["team_roles_id"] for v in history["team_roles_versions"]} == {
        first["team_roles_id"],
        new_id,
    }
    deactivated = await _request(env, "POST", "/v1/roles/deactivate")
    assert deactivated.status_code == 200, deactivated.text
    replaced = deactivated.json()
    assert replaced["deactivated"] is True
    # The deactivation's id and version are the empty bundle now active.
    now_active = (await _request(env, "GET", "/v1/roles/active")).json()
    assert replaced["active_team_roles_id"] == now_active["team_roles_id"] != new_id
    assert replaced["version"] == now_active["version"]
    assert now_active["roles"] == {}

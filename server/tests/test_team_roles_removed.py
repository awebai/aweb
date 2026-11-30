"""The team roles routes, their table and the role columns are gone (E1, aweb-adzb).

Each former route answers 404 to a correctly signed team member, and the
migrated schema has no team_roles table and no role column on agents or
workspaces.
"""

from __future__ import annotations

import pytest

from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401
from test_operator_audit_http import _request

__all__ = ["privacy_app"]

# Parameter ids are the paths, so every pytest-xdist worker must build the same ones: the bundle
# id is a constant, and the team, which differs per process, is filled in by the test.
BUNDLE = "00000000-0000-4000-8000-000000000001"
REMOVED_ROUTES = [
    ("GET", "/v1/roles/active", None),
    ("GET", "/v1/roles/history", None),
    ("GET", f"/v1/roles/{BUNDLE}", None),
    ("POST", "/v1/roles", {"bundle": {"roles": {}}}),
    ("POST", f"/v1/roles/{BUNDLE}/activate", None),
    ("POST", "/v1/roles/reset", None),
    ("POST", "/v1/roles/deactivate", None),
    ("GET", "/v1/teams/{team}/roles/active", None),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path,body", REMOVED_ROUTES)
async def test_a_removed_roles_route_answers_404(privacy_app, method, path, body):
    response = await _request(privacy_app, method, path.format(team=TEAM), body)
    assert response.status_code == 404, response.text


@pytest.mark.asyncio
async def test_the_migrated_schema_has_no_team_roles_or_role_columns(privacy_app):
    db = privacy_app.db
    assert await db.fetch_value("SELECT to_regclass('{{tables.team_roles}}')") is None
    for table in ("{{tables.agents}}", "{{tables.workspaces}}"):
        assert (
            await db.fetch_value(
                "SELECT count(*) FROM pg_attribute "
                f"WHERE attrelid = '{table}'::regclass "
                "AND attname = 'role' AND NOT attisdropped"
            )
            == 0
        ), table

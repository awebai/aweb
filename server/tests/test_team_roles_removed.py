"""The team roles routes, their table and the role columns are gone (E1, aweb-adzb).

Each former route answers 404 to a correctly signed team member, and the
migrated schema has no team_roles table and no role column on agents or
workspaces.
"""

from __future__ import annotations

from uuid import uuid4

import pytest

from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401
from test_operator_audit_http import _request

__all__ = ["privacy_app"]

REMOVED_ROUTES = [
    ("GET", "/v1/roles/active", None),
    ("GET", "/v1/roles/history", None),
    ("GET", f"/v1/roles/{uuid4()}", None),
    ("POST", "/v1/roles", {"bundle": {"roles": {}}}),
    ("POST", f"/v1/roles/{uuid4()}/activate", None),
    ("POST", "/v1/roles/reset", None),
    ("POST", "/v1/roles/deactivate", None),
    ("GET", f"/v1/teams/{TEAM}/roles/active", None),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path,body", REMOVED_ROUTES)
async def test_a_removed_roles_route_answers_404(privacy_app, method, path, body):
    response = await _request(privacy_app, method, path, body)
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

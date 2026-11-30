"""The team instructions routes and their table are gone (E1, aweb-adzb).

Each former route answers 404 to a correctly signed team member, and the
migrated schema has no team_instructions table.
"""

from __future__ import annotations

import pytest

from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401
from test_operator_audit_http import _request

__all__ = ["privacy_app"]

# Parameters are built at import, so they must be the same in every
# pytest-xdist worker, or the workers collect different tests and abort: the
# document ID is fixed, and the per-process team is filled in at run time.
DOCUMENT_ID = "00000000-0000-4000-8000-000000000001"

REMOVED_ROUTES = [
    ("GET", "/v1/instructions/active", None),
    ("GET", "/v1/instructions/history", None),
    ("GET", f"/v1/instructions/{DOCUMENT_ID}", None),
    ("POST", "/v1/instructions", {"document": {"body_md": "removed"}}),
    ("POST", f"/v1/instructions/{DOCUMENT_ID}/activate", None),
    ("POST", "/v1/instructions/reset", None),
    ("GET", "/v1/teams/{team}/instructions/active", None),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path,body", REMOVED_ROUTES)
async def test_a_removed_instructions_route_answers_404(
    privacy_app, method, path, body
):
    response = await _request(privacy_app, method, path.format(team=TEAM), body)
    assert response.status_code == 404, response.text


@pytest.mark.asyncio
async def test_the_migrated_schema_has_no_team_instructions_table(privacy_app):
    assert (
        await privacy_app.db.fetch_value(
            "SELECT to_regclass('{{tables.team_instructions}}')"
        )
        is None
    )

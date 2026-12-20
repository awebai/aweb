"""Member cleanup rules through real aweb, AWID, PostgreSQL and Redis."""

from uuid import UUID

from test_dashboard_privacy import TEAM
from test_dashboard_privacy import privacy_app
from test_workspace_liveness_http import (
    _send_member_request,
)

__all__ = ["privacy_app"]


async def _acquire_lock(
    env, *, alias: str, resource_key: str, team_id: str = TEAM
) -> None:
    response = await _send_member_request(
        env,
        alias=alias,
        method="POST",
        path="/v1/reservations",
        body={"resource_key": resource_key, "ttl_seconds": 600},
        team_id=team_id,
    )
    assert response.status_code == 200, response.text


async def _connect_repo_workspaces(env, *aliases: str) -> UUID:
    repo_id = None
    for alias in aliases:
        response = await _send_member_request(
            env,
            alias=alias,
            method="POST",
            path="/v1/connect",
            body={
                "hostname": "cleanup-tests",
                "workspace_path": f"/tmp/member-cleanup/{alias}",
                "repo_origin": "https://github.com/example/member-cleanup.git",
            },
        )
        assert response.status_code == 200, response.text
        workspace_repo = await env.db.fetch_value(
            "SELECT repo_id FROM {{tables.workspaces}} WHERE workspace_id=$1",
            env.actors[alias].workspace,
        )
        assert workspace_repo is not None
        if repo_id is not None:
            assert workspace_repo == repo_id
        repo_id = workspace_repo
    return repo_id

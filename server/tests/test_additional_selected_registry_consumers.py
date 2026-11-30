"""Actual admitted-membership and signed-controller neighbors on resource-only roots."""

from datetime import datetime, timezone

import pytest

from awid.signing import sign_message
from aweb.application_state import RegistryClientUnavailable
from aweb.routes.service_registration import (
    TeamServiceRegisterRequest,
    _team_service_register_signature_payload,
    register_team_with_service,
)
from test_dashboard_privacy import TEAM, privacy_app as privacy_app
from test_selected_registry_consumers import root_app, root_request

__all__ = ["privacy_app"]


@pytest.mark.asyncio
@pytest.mark.parametrize("missing", [False, True])
async def test_controller_service_registration_uses_selected_root_registry(
    privacy_app, monkeypatch, missing
):
    env = privacy_app
    origin = "https://aweb.example.test"
    monkeypatch.setenv("AWEB_DISCOVERY_ORIGIN", origin)
    body = TeamServiceRegisterRequest(
        awid_team_id=TEAM,
        service_url=origin,
        dry_run=True,
        timestamp=datetime.now(timezone.utc).isoformat(),
        controller_signature="pending",
    )
    body.controller_signature = sign_message(
        env.team_sk, _team_service_register_signature_payload(body)
    )
    registry = env.app.state.awid_registry_client
    root = root_app(env.app, None if missing else registry)
    if missing:
        root.state.awid_registry_client = registry
        with pytest.raises(RegistryClientUnavailable) as refused:
            await register_team_with_service(body, root_request(root), db=env.infra)
        assert refused.value.status_code == 503
        assert refused.value.code == "registry_client_unavailable"
    else:
        assert not hasattr(root.state, "awid_registry_client")
        result = await register_team_with_service(
            body, root_request(root), db=env.infra
        )
        assert result.status == "dry-run"
        assert result.team_did_key == env.team_did
        assert result.awid_team_id == TEAM

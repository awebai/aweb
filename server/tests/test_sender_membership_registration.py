"""Participant-scoped sender projections obey the staged registration rule."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from enum import StrEnum

import pytest
from prometheus_client import REGISTRY
from aweb.certificate_registration import RegistrationMode
from awid.signing import canonical_json_bytes, sign_message
from test_cli_never_grants import registry_listener
from test_dashboard_privacy import TEAM
from test_dashboard_privacy import privacy_app as privacy_app
from test_member_team_key import _connect


async def _v2_request(env, alias, method, path, body=None):
    actor = env.actors[alias]
    content = canonical_json_bytes(body) if body is not None else b""
    timestamp = datetime.now(timezone.utc).isoformat()
    origin = str(env.client.base_url).rstrip("/")
    env.app.state.public_origin = origin
    signed = canonical_json_bytes(
        dict(
            v=2,
            aud=origin,
            method=method,
            path=path,
            team_id=TEAM,
            timestamp=timestamp,
            body_sha256=hashlib.sha256(content).hexdigest(),
        )
    )
    headers = {
        "Authorization": f"DIDKey {actor.did} {sign_message(actor.sk, signed)}",
        "X-AWID-Team-Certificate": actor.certificate,
        "X-AWEB-Signed-Payload": base64.urlsafe_b64encode(signed).decode().rstrip("="),
        "X-AWEB-Timestamp": timestamp,
        "Content-Type": "application/json",
    }
    return await env.client.request(method, path, content=content, headers=headers)


__all__ = ["privacy_app"]


class RegistrationRequirement(StrEnum):
    OFF = "false"
    ENFORCE = "true"


@pytest.mark.asyncio
@pytest.mark.parametrize("requirement", list(RegistrationRequirement))
async def test_sender_membership_uses_registered_certificate_requirement(
    privacy_app, monkeypatch, requirement
):
    env = privacy_app
    monkeypatch.setenv("AWEB_REQUIRE_REGISTERED_CERTIFICATES", "false")
    sender, recipient = env.actors["alice"], env.actors["bob"]
    async with registry_listener(env) as (registry, _):
        for actor, alias in ((sender, "alice"), (recipient, "bob")):
            assert (
                await _connect(
                    env,
                    (actor.sk, actor.did, alias),
                    actor.certificate,
                    creator_chain=True,
                )
            ).status_code == 200
        # The reader has an actual registered certificate. The writer's valid
        # signed legacy certificate remains deliberately unregistered.
        cert = json.loads(base64.b64decode(recipient.certificate))
        await registry.register_team_certificate(
            "example.test",
            TEAM.split(":", 1)[0],
            team_controller_signing_key=env.team_sk,
            certificate_id=cert["certificate_id"],
            member_did_key=recipient.did,
            member_did_aw=None,
            member_address=None,
            alias="bob",
            identity_scope="local",
            certificate=recipient.certificate,
        )
        sent = await _v2_request(
            env,
            "alice",
            "POST",
            "/v1/messages",
            {
                "to_did": recipient.did,
                "subject": "Registration",
                "body": "Legacy sender",
            },
        )
        assert sent.status_code == 200, sent.text
        monkeypatch.setenv("AWEB_REQUIRE_REGISTERED_CERTIFICATES", requirement.value)
        mode = (
            RegistrationMode.REQUIRED
            if requirement is RegistrationRequirement.ENFORCE
            else RegistrationMode.NOT_REQUIRED
        )
        labels = {"enforcement": mode.value, "outcome": "would_refuse"}
        metric = "aweb_certificate_registration_observations_total"
        before = REGISTRY.get_sample_value(metric, labels) or 0
        shown = await _v2_request(
            env, "bob", "GET", f"/v1/messages/{sent.json()['message_id']}"
        )
        assert shown.status_code == 200, shown.text
        expected = (
            "inactive" if requirement is RegistrationRequirement.ENFORCE else "active"
        )
        assert shown.json()["sender_membership"]["state"] == expected
        assert (REGISTRY.get_sample_value(metric, labels) or 0) == before + int(
            requirement is RegistrationRequirement.ENFORCE
        )

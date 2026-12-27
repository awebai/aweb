"""Target-bound auth and legacy usage through real aweb/AWID/PG/Redis."""

import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest
from awid.signing import canonical_json_bytes, sign_message
from chat_stream_support import _session
from request_signing import signed_request_headers
from team_member_http import admit_team_member
from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401

__all__ = ["privacy_app"]


def v2_headers(
    env,
    family,
    *,
    method="GET",
    path="/v1/messages/inbox",
    body=b"",
    identity_did_aw="",
    **changes,
):
    actor = env.actors["alice"]
    claims = (
        {"team_id": TEAM, "certificate": actor.certificate}
        if family == "certificate"
        else {"did_aw": identity_did_aw}
    )
    headers = signed_request_headers(
        actor.sk,
        actor.did,
        audience=str(env.client.base_url).rstrip("/"),
        method=method,
        path=path,
        body=body,
        **{**claims, **changes},
    )
    if "did_aw" in changes:
        # Only the signed claim changes: the header still names the caller.
        headers.pop("X-AWEB-DID-AW", None)
        if identity_did_aw:
            headers["X-AWEB-DID-AW"] = identity_did_aw
    return headers


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "family,global_identity",
    [("identity", False), ("identity", True), ("certificate", False)],
)
async def test_v2_auth_accepts_correct_request_and_rejects_retargeting(
    privacy_app, family, global_identity
):
    env = privacy_app
    env.app.state.public_origin = str(env.client.base_url).rstrip("/")
    stable_id = ""
    if global_identity:
        from awid.did import stable_id_from_did_key

        actor = env.actors["alice"]
        await env.app.state.awid_registry_client.register_did(actor.did, actor.sk)
        stable_id = stable_id_from_did_key(actor.did)

    def headers(**kwargs):
        return v2_headers(env, family, identity_did_aw=stable_id, **kwargs)

    path = "/v1/messages/inbox?limit=1&opaque=a%2Fb"
    response = await env.client.get(path, headers=headers(path=path))
    assert response.status_code == 200, response.text
    for mutation in (
        {"method": "POST"},
        {"path": "/v1/messages/inbox?limit=2&opaque=a%2Fb"},
        {"aud": "https://different.example.test"},
        {"body_sha256": "0" * 64},
        {"team_id": "other:example.test"}
        if family == "certificate"
        else {"did_aw": "did:aw:other"},
        {"v": 1},
    ):
        response = await env.client.get(
            path, headers=headers(**{"path": path, **mutation})
        )
        assert response.status_code == 401, (mutation, response.text)
    response = await env.client.get(
        path.replace("a%2Fb", "a%2fb"), headers=headers(path=path)
    )
    assert response.status_code == 401, response.text

    # Bind real mutating request bytes as well as an empty GET body.
    body = json.dumps(
        {"to_did": env.actors["bob"].did, "subject": "v2", "body": "bound"}
    ).encode()
    signed = headers(method="POST", path="/v1/messages", body=body)
    signed["Content-Type"] = "application/json"
    response = await env.client.post("/v1/messages", content=body, headers=signed)
    assert response.status_code == 200, response.text
    response = await env.client.post(
        "/v1/messages", content=body.replace(b"bound", b"other"), headers=signed
    )
    assert response.status_code == 401, response.text


# The routes that released programs still sign the older way, on each lane that
# the route takes, and an ordinary read of the identity lane.
UNBOUND_REQUESTS = [
    ("certificate", "POST", "/v1/connect"),
    ("certificate", "GET", "/v1/events/stream?deadline={deadline}"),
    ("certificate", "GET", "/v1/chat/sessions/{session}/stream?deadline={deadline}"),
    ("identity", "GET", "/v1/chat/sessions/{session}/stream?deadline={deadline}"),
    ("identity", "GET", "/v1/messages/inbox"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("family,method,route", UNBOUND_REQUESTS)
async def test_a_signature_that_names_no_request_is_refused(
    privacy_app, family, method, route
):
    """The older form signs the caller, the time and the body, so it could be
    replayed to another route or server. Its neighbour is the same request
    with the request-bound payload."""
    env = privacy_app
    actor = env.actors["alice"]
    await admit_team_member(env, alias="alice")
    deadline = datetime.now(timezone.utc) + timedelta(seconds=5)
    path = route.format(
        session=await _session(env, "alice", "bob"),
        deadline=deadline.strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    body = b"{}" if method == "POST" else b""
    bound = v2_headers(env, family, method=method, path=path, body=body)
    bound["Content-Type"] = "application/json"

    async def answer(headers):
        async with env.client.stream(
            method, path, content=body, headers=headers
        ) as response:
            # An accepted stream stays open; a refusal is a whole answer.
            if response.status_code != 200:
                await response.aread()
            return response

    accepted = await answer(bound)
    assert accepted.status_code == 200, accepted.text

    unbound = {k: v for k, v in bound.items() if k != "X-AWEB-Signed-Payload"}
    claims = {
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "timestamp": bound["X-AWEB-Timestamp"],
        **({"team_id": TEAM} if family == "certificate" else {"did_aw": ""}),
    }
    signature = sign_message(actor.sk, canonical_json_bytes(claims))
    unbound["Authorization"] = f"DIDKey {actor.did} {signature}"
    refused = await answer(unbound)
    assert refused.status_code == 401, refused.text
    assert refused.json()["detail"]["code"] == "client_too_old"
    assert "Use the aweb client" in refused.text

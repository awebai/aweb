from __future__ import annotations

from datetime import datetime, timezone

import pytest

from awid.did import did_from_public_key, generate_keypair, stable_id_from_did_key
from awid.log import identity_state_hash, log_entry_payload
from awid.signing import sign_message

from conftest import controller_auth, misattributed_auth
from test_certificates import _signed_certificate_blob


async def _register_namespace(client, signing_key, controller_did, domain):
    """Register a namespace so team operations can verify the controller."""
    auth = controller_auth(signing_key, domain=domain, operation="register")
    resp = await client.post(
        "/v1/namespaces",
        json={"domain": domain},
        auth=auth,
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _register_identity(client, signing_key, did_key):
    did_aw = stable_id_from_did_key(did_key)
    timestamp = (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    state_hash = identity_state_hash(did_aw=did_aw, current_did_key=did_key)
    proof = sign_message(
        signing_key,
        log_entry_payload(
            did_aw=did_aw,
            seq=1,
            operation="register_did",
            previous_did_key=None,
            new_did_key=did_key,
            prev_entry_hash=None,
            state_hash=state_hash,
            authorized_by=did_key,
            timestamp=timestamp,
        ),
    )
    resp = await client.post(
        "/v1/did",
        json={
            "did_aw": did_aw,
            "new_did_key": did_key,
            "operation": "register_did",
            "previous_did_key": None,
            "prev_entry_hash": None,
            "seq": 1,
            "state_hash": state_hash,
            "authorized_by": did_key,
            "timestamp": timestamp,
            "proof": proof,
        },
    )
    assert resp.status_code == 200, resp.text
    return did_aw


async def _register_member_address(
    client, ns_key, ns_did, domain, name, member_key, member_did_key
):
    did_aw = await _register_identity(client, member_key, member_did_key)
    auth = controller_auth(
        ns_key, domain=domain, operation="register_address", name=name
    )
    resp = await client.post(
        f"/v1/namespaces/{domain}/addresses",
        json={
            "name": name,
            "did_aw": did_aw,
            "current_did_key": member_did_key,
            "reachability": "public",
        },
        auth=auth,
    )
    assert resp.status_code == 200, resp.text
    return did_aw


# ---------------------------------------------------------------------------
# POST /v1/namespaces/{domain}/teams — create team
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_team(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "acme.com")

    _, team_pub = generate_keypair()
    team_did_key = did_from_public_key(team_pub)

    auth = controller_auth(
        signing_key,
        domain="acme.com",
        operation="create_team",
        team_did_key=team_did_key,
        name="backend",
    )
    resp = await client.post(
        "/v1/namespaces/acme.com/teams",
        json={
            "name": "backend",
            "display_name": "Backend Team",
            "team_did_key": team_did_key,
        },
        auth=auth,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["team_id"] == "backend:acme.com"
    assert body["domain"] == "acme.com"
    assert body["name"] == "backend"
    assert body["display_name"] == "Backend Team"
    assert body["team_did_key"] == team_did_key
    assert "team_id" in body
    assert "created_at" in body


@pytest.mark.asyncio
async def test_create_team_duplicate_returns_409(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "dup.com")

    _, team_pub = generate_keypair()
    team_did_key = did_from_public_key(team_pub)

    auth = controller_auth(
        signing_key,
        domain="dup.com",
        operation="create_team",
        team_did_key=team_did_key,
        name="ops",
    )
    await client.post(
        "/v1/namespaces/dup.com/teams",
        json={"name": "ops", "team_did_key": team_did_key},
        auth=auth,
    )

    auth = controller_auth(
        signing_key,
        domain="dup.com",
        operation="create_team",
        team_did_key=team_did_key,
        name="ops",
    )
    resp = await client.post(
        "/v1/namespaces/dup.com/teams",
        json={"name": "ops", "team_did_key": team_did_key},
        auth=auth,
    )
    assert resp.status_code == 409


@pytest.mark.asyncio
async def test_create_team_wrong_key_returns_403(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "auth.com")

    wrong_key, wrong_pub = generate_keypair()

    _, team_pub = generate_keypair()
    team_did_key = did_from_public_key(team_pub)

    auth = controller_auth(
        wrong_key,
        domain="auth.com",
        operation="create_team",
        team_did_key=team_did_key,
        name="x",
    )
    resp = await client.post(
        "/v1/namespaces/auth.com/teams",
        json={"name": "x", "team_did_key": team_did_key},
        auth=auth,
    )
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_create_team_nonexistent_namespace_returns_404(
    client, controller_identity
):
    signing_key, controller_did = controller_identity

    _, team_pub = generate_keypair()
    team_did_key = did_from_public_key(team_pub)

    auth = controller_auth(
        signing_key,
        domain="noexist.com",
        operation="create_team",
        team_did_key=team_did_key,
        name="x",
    )
    resp = await client.post(
        "/v1/namespaces/noexist.com/teams",
        json={"name": "x", "team_did_key": team_did_key},
        auth=auth,
    )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_create_team_no_auth_returns_401(client):
    _, pub = generate_keypair()
    resp = await client.post(
        "/v1/namespaces/acme.com/teams",
        json={"name": "x", "team_did_key": did_from_public_key(pub)},
    )
    assert resp.status_code == 401


# ---------------------------------------------------------------------------
# GET /v1/namespaces/{domain}/teams — list teams
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_teams(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "list.com")

    for name in ["alpha", "beta"]:
        _, pub = generate_keypair()
        auth = controller_auth(
            signing_key,
            domain="list.com",
            operation="create_team",
            team_did_key=did_from_public_key(pub),
            name=name,
        )
        await client.post(
            "/v1/namespaces/list.com/teams",
            # Public: anonymous enumeration only lists public teams.
            json={
                "name": name,
                "team_did_key": did_from_public_key(pub),
                "visibility": "public",
            },
            auth=auth,
        )

    resp = await client.get("/v1/namespaces/list.com/teams")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["teams"]) == 2
    names = {t["name"] for t in body["teams"]}
    assert names == {"alpha", "beta"}


@pytest.mark.asyncio
async def test_list_teams_empty_namespace(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "empty.com")

    resp = await client.get("/v1/namespaces/empty.com/teams")
    assert resp.status_code == 200
    assert resp.json()["teams"] == []


# ---------------------------------------------------------------------------
# GET /v1/namespaces/{domain}/teams/{name} — get team
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_team(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "get.com")

    _, pub = generate_keypair()
    team_did_key = did_from_public_key(pub)
    auth = controller_auth(
        signing_key,
        domain="get.com",
        operation="create_team",
        team_did_key=team_did_key,
        name="infra",
    )
    await client.post(
        "/v1/namespaces/get.com/teams",
        # Public: this test reads the team anonymously; the private-team read
        # matrix lives in test_team_visibility_enforcement.py.
        json={"name": "infra", "team_did_key": team_did_key, "visibility": "public"},
        auth=auth,
    )

    resp = await client.get("/v1/namespaces/get.com/teams/infra")
    assert resp.status_code == 200
    body = resp.json()
    assert body["team_id"] == "infra:get.com"
    assert body["name"] == "infra"
    assert body["team_did_key"] == team_did_key
    assert body["visibility"] == "public"


@pytest.mark.asyncio
async def test_get_team_member_by_alias(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "members.com")

    team_key, team_pub = generate_keypair()
    team_did_key = did_from_public_key(team_pub)
    auth = controller_auth(
        signing_key,
        domain="members.com",
        operation="create_team",
        team_did_key=team_did_key,
        name="backend",
    )
    resp = await client.post(
        "/v1/namespaces/members.com/teams",
        # Public: the member resolve below is anonymous.
        json={"name": "backend", "team_did_key": team_did_key, "visibility": "public"},
        auth=auth,
    )
    assert resp.status_code == 200, resp.text

    member_key, member_pub = generate_keypair()
    member_did_key = did_from_public_key(member_pub)
    member_did_aw = await _register_member_address(
        client,
        signing_key,
        controller_did,
        "members.com",
        "alice",
        member_key,
        member_did_key,
    )
    auth = controller_auth(
        team_key,
        domain="members.com",
        operation="register_certificate",
        team_name="backend",
        certificate_id="cert-1",
    )
    resp = await client.post(
        "/v1/namespaces/members.com/teams/backend/certificates",
        json={
            "certificate_id": "cert-1",
            "member_did_key": member_did_key,
            "member_did_aw": member_did_aw,
            "member_address": "members.com/alice",
            "alias": "alice",
            "identity_scope": "global",
            "certificate": _signed_certificate_blob(
                team_key,
                certificate_id="cert-1",
                team_id="backend:members.com",
                team_did_key=team_did_key,
                member_did_key=member_did_key,
                member_did_aw=member_did_aw,
                member_address="members.com/alice",
                alias="alice",
            ),
        },
        auth=auth,
    )
    assert resp.status_code == 200, resp.text

    resp = await client.get("/v1/namespaces/members.com/teams/backend/members/alice")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["team_id"] == "backend:members.com"
    assert body["certificate_id"] == "cert-1"
    assert body["member_did_aw"] == member_did_aw
    assert body["member_address"] == "members.com/alice"
    assert body["alias"] == "alice"
    assert body["identity_scope"] == "global"
    assert "lifetime" not in body


@pytest.mark.asyncio
async def test_register_certificate_rejects_duplicate_active_alias(
    client, controller_identity
):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "dupalias.com")

    team_key, team_pub = generate_keypair()
    team_did_key = did_from_public_key(team_pub)
    auth = controller_auth(
        signing_key,
        domain="dupalias.com",
        operation="create_team",
        team_did_key=team_did_key,
        name="backend",
    )
    resp = await client.post(
        "/v1/namespaces/dupalias.com/teams",
        json={"name": "backend", "team_did_key": team_did_key},
        auth=auth,
    )
    assert resp.status_code == 200, resp.text

    _, member1_pub = generate_keypair()
    auth = controller_auth(
        team_key,
        domain="dupalias.com",
        operation="register_certificate",
        team_name="backend",
        certificate_id="cert-1",
    )
    resp = await client.post(
        "/v1/namespaces/dupalias.com/teams/backend/certificates",
        json={
            "certificate_id": "cert-1",
            "member_did_key": did_from_public_key(member1_pub),
            "alias": "alice",
            "identity_scope": "global",
            "certificate": _signed_certificate_blob(
                team_key,
                certificate_id="cert-1",
                team_id="backend:dupalias.com",
                team_did_key=team_did_key,
                member_did_key=did_from_public_key(member1_pub),
                alias="alice",
            ),
        },
        auth=auth,
    )
    assert resp.status_code == 200, resp.text

    _, member2_pub = generate_keypair()
    auth = controller_auth(
        team_key,
        domain="dupalias.com",
        operation="register_certificate",
        team_name="backend",
        certificate_id="cert-2",
    )
    resp = await client.post(
        "/v1/namespaces/dupalias.com/teams/backend/certificates",
        json={
            "certificate_id": "cert-2",
            "member_did_key": did_from_public_key(member2_pub),
            "alias": "alice",
            "identity_scope": "global",
            "certificate": _signed_certificate_blob(
                team_key,
                certificate_id="cert-2",
                team_id="backend:dupalias.com",
                team_did_key=team_did_key,
                member_did_key=did_from_public_key(member2_pub),
                alias="alice",
            ),
        },
        auth=auth,
    )
    assert resp.status_code == 409, resp.text
    assert resp.json() == {
        "detail": {"code": "alias_active", "message": "Alias already active in team"}
    }


@pytest.mark.asyncio
async def test_create_team_accepts_public_visibility(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "public.com")

    _, pub = generate_keypair()
    team_did_key = did_from_public_key(pub)
    auth = controller_auth(
        signing_key,
        domain="public.com",
        operation="create_team",
        team_did_key=team_did_key,
        name="showcase",
    )
    resp = await client.post(
        "/v1/namespaces/public.com/teams",
        json={"name": "showcase", "team_did_key": team_did_key, "visibility": "public"},
        auth=auth,
    )

    assert resp.status_code == 200, resp.text
    assert resp.json()["visibility"] == "public"


@pytest.mark.asyncio
async def test_get_team_not_found(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "miss.com")

    resp = await client.get("/v1/namespaces/miss.com/teams/nope")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_get_team_read_only_availability_contract(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "avail.com")

    # Free team name: AC can treat unauthenticated 404 as available.
    resp = await client.get("/v1/namespaces/avail.com/teams/default")
    assert resp.status_code == 404

    _, pub = generate_keypair()
    auth = controller_auth(
        signing_key,
        domain="avail.com",
        operation="create_team",
        team_did_key=did_from_public_key(pub),
        name="default",
    )
    resp = await client.post(
        "/v1/namespaces/avail.com/teams",
        json={"name": "default", "team_did_key": did_from_public_key(pub)},
        auth=auth,
    )
    assert resp.status_code == 200, resp.text

    # Existing active team: any non-404 means unavailable/taken. A team
    # created with the default (private) visibility answers unauthenticated
    # reads with 403 team_private — existence is deliberately disclosed so
    # this availability contract keeps working.
    resp = await client.get("/v1/namespaces/avail.com/teams/default")
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"]["code"] == "team_private"

    auth = controller_auth(
        signing_key,
        domain="avail.com",
        operation="delete_team",
        team_name="default",
    )
    resp = await client.delete("/v1/namespaces/avail.com/teams/default", auth=auth)
    assert resp.status_code == 200, resp.text

    # Deleted teams no longer block the availability check, matching create semantics.
    resp = await client.get("/v1/namespaces/avail.com/teams/default")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_get_team_availability_contract_rejects_invalid_slug(
    client, controller_identity
):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "badslug.com")

    resp = await client.get("/v1/namespaces/badslug.com/teams/BadSlug")
    assert resp.status_code == 422
    assert "lowercase alphanumeric" in resp.text


# ---------------------------------------------------------------------------
# DELETE /v1/namespaces/{domain}/teams/{name}
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_delete_team(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "del.com")

    _, pub = generate_keypair()
    auth = controller_auth(
        signing_key,
        domain="del.com",
        operation="create_team",
        team_did_key=did_from_public_key(pub),
        name="old",
    )
    await client.post(
        "/v1/namespaces/del.com/teams",
        json={"name": "old", "team_did_key": did_from_public_key(pub)},
        auth=auth,
    )

    auth = controller_auth(
        signing_key,
        domain="del.com",
        operation="delete_team",
        team_name="old",
    )
    resp = await client.delete("/v1/namespaces/del.com/teams/old", auth=auth)
    assert resp.status_code == 200

    # Should be gone from GET
    resp = await client.get("/v1/namespaces/del.com/teams/old")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_delete_team_wrong_key_returns_403(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "delfail.com")

    _, pub = generate_keypair()
    auth = controller_auth(
        signing_key,
        domain="delfail.com",
        operation="create_team",
        team_did_key=did_from_public_key(pub),
        name="x",
    )
    await client.post(
        "/v1/namespaces/delfail.com/teams",
        json={"name": "x", "team_did_key": did_from_public_key(pub)},
        auth=auth,
    )

    wrong_key, wrong_pub = generate_keypair()
    auth = controller_auth(
        wrong_key,
        domain="delfail.com",
        operation="delete_team",
        team_name="x",
    )
    resp = await client.delete("/v1/namespaces/delfail.com/teams/x", auth=auth)
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_delete_team_no_auth_returns_401(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "delnoauth.com")

    resp = await client.delete("/v1/namespaces/delnoauth.com/teams/x")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_delete_team_not_found(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "delnf.com")

    auth = controller_auth(
        signing_key,
        domain="delnf.com",
        operation="delete_team",
        team_name="nope",
    )
    resp = await client.delete("/v1/namespaces/delnf.com/teams/nope", auth=auth)
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_delete_team_with_active_certificates_returns_409(
    client, controller_identity
):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "delactive.com")

    team_key, team_pub = generate_keypair()
    team_did_key = did_from_public_key(team_pub)
    auth = controller_auth(
        signing_key,
        domain="delactive.com",
        operation="create_team",
        team_did_key=team_did_key,
        name="ops",
    )
    resp = await client.post(
        "/v1/namespaces/delactive.com/teams",
        json={"name": "ops", "team_did_key": team_did_key},
        auth=auth,
    )
    assert resp.status_code == 200, resp.text

    _, member_pub = generate_keypair()
    auth = controller_auth(
        team_key,
        domain="delactive.com",
        operation="register_certificate",
        team_name="ops",
        certificate_id="cert-active-1",
    )
    resp = await client.post(
        "/v1/namespaces/delactive.com/teams/ops/certificates",
        json={
            "certificate_id": "cert-active-1",
            "member_did_key": did_from_public_key(member_pub),
            "alias": "bot",
            "certificate": _signed_certificate_blob(
                team_key,
                certificate_id="cert-active-1",
                team_id="ops:delactive.com",
                team_did_key=team_did_key,
                member_did_key=did_from_public_key(member_pub),
                alias="bot",
            ),
        },
        auth=auth,
    )
    assert resp.status_code == 200, resp.text

    auth = controller_auth(
        signing_key,
        domain="delactive.com",
        operation="delete_team",
        team_name="ops",
    )
    resp = await client.delete("/v1/namespaces/delactive.com/teams/ops", auth=auth)
    assert resp.status_code == 409


@pytest.mark.asyncio
async def test_delete_team_bad_signature_returns_401(client, controller_identity):
    signing_key, controller_did = controller_identity
    wrong_key, _ = generate_keypair()
    await _register_namespace(client, signing_key, controller_did, "delbadsig.com")

    _, pub = generate_keypair()
    auth = controller_auth(
        signing_key,
        domain="delbadsig.com",
        operation="create_team",
        team_did_key=did_from_public_key(pub),
        name="ops",
    )
    resp = await client.post(
        "/v1/namespaces/delbadsig.com/teams",
        json={"name": "ops", "team_did_key": did_from_public_key(pub)},
        auth=auth,
    )
    assert resp.status_code == 200, resp.text

    auth = misattributed_auth(
        wrong_key,
        controller_did,
        domain="delbadsig.com",
        operation="delete_team",
        team_name="ops",
    )
    resp = await client.delete("/v1/namespaces/delbadsig.com/teams/ops", auth=auth)
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_delete_team_wrong_operation_returns_401(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "delwrongop.com")

    _, pub = generate_keypair()
    auth = controller_auth(
        signing_key,
        domain="delwrongop.com",
        operation="create_team",
        team_did_key=did_from_public_key(pub),
        name="ops",
    )
    resp = await client.post(
        "/v1/namespaces/delwrongop.com/teams",
        json={"name": "ops", "team_did_key": did_from_public_key(pub)},
        auth=auth,
    )
    assert resp.status_code == 200, resp.text

    auth = controller_auth(
        signing_key,
        domain="delwrongop.com",
        operation="delete",
        team_name="ops",
    )
    resp = await client.delete("/v1/namespaces/delwrongop.com/teams/ops", auth=auth)
    assert resp.status_code == 401


# ---------------------------------------------------------------------------
# POST /v1/namespaces/{domain}/teams/{name}/rotate — rotate team key
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rotate_team_key(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "rot.com")

    _, pub = generate_keypair()
    old_did_key = did_from_public_key(pub)
    auth = controller_auth(
        signing_key,
        domain="rot.com",
        operation="create_team",
        team_did_key=old_did_key,
        name="svc",
    )
    await client.post(
        "/v1/namespaces/rot.com/teams",
        # Public: the post-rotate confirmation read below is anonymous.
        json={"name": "svc", "team_did_key": old_did_key, "visibility": "public"},
        auth=auth,
    )

    _, new_pub = generate_keypair()
    new_did_key = did_from_public_key(new_pub)
    auth = controller_auth(
        signing_key,
        domain="rot.com",
        operation="rotate_team_key",
        name="svc",
        expected_team_did_key=old_did_key,
        new_team_did_key=new_did_key,
    )
    resp = await client.post(
        "/v1/namespaces/rot.com/teams/svc/rotate",
        json={"expected_team_did_key": old_did_key, "new_team_did_key": new_did_key},
        auth=auth,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["team_did_key"] == new_did_key
    assert body["key_changed"] is True

    # Confirm the key persisted
    resp = await client.get("/v1/namespaces/rot.com/teams/svc")
    assert resp.json()["team_did_key"] == new_did_key


@pytest.mark.asyncio
async def test_rotate_team_key_wrong_controller_returns_403(
    client, controller_identity
):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "rotfail.com")

    _, pub = generate_keypair()
    auth = controller_auth(
        signing_key,
        domain="rotfail.com",
        operation="create_team",
        team_did_key=did_from_public_key(pub),
        name="x",
    )
    await client.post(
        "/v1/namespaces/rotfail.com/teams",
        json={"name": "x", "team_did_key": did_from_public_key(pub)},
        auth=auth,
    )

    wrong_key, wrong_pub = generate_keypair()
    _, new_pub = generate_keypair()
    new_did_key = did_from_public_key(new_pub)
    auth = controller_auth(
        wrong_key,
        domain="rotfail.com",
        operation="rotate_team_key",
        name="x",
        expected_team_did_key=did_from_public_key(pub),
        new_team_did_key=new_did_key,
    )
    resp = await client.post(
        "/v1/namespaces/rotfail.com/teams/x/rotate",
        json={
            "expected_team_did_key": did_from_public_key(pub),
            "new_team_did_key": new_did_key,
        },
        auth=auth,
    )
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_rotate_team_key_no_auth_returns_401(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "rotnoauth.com")

    _, pub = generate_keypair()
    resp = await client.post(
        "/v1/namespaces/rotnoauth.com/teams/x/rotate",
        json={
            "expected_team_did_key": did_from_public_key(pub),
            "new_team_did_key": did_from_public_key(pub),
        },
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_rotate_team_key_not_found(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "rotnf.com")

    _, new_pub = generate_keypair()
    new_did_key = did_from_public_key(new_pub)
    auth = controller_auth(
        signing_key,
        domain="rotnf.com",
        operation="rotate_team_key",
        name="nope",
        expected_team_did_key=new_did_key,
        new_team_did_key=new_did_key,
    )
    resp = await client.post(
        "/v1/namespaces/rotnf.com/teams/nope/rotate",
        json={"expected_team_did_key": new_did_key, "new_team_did_key": new_did_key},
        auth=auth,
    )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_rotate_same_key_reports_no_invalidation(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "same.com")

    _, pub = generate_keypair()
    team_did_key = did_from_public_key(pub)
    auth = controller_auth(
        signing_key,
        domain="same.com",
        operation="create_team",
        team_did_key=team_did_key,
        name="x",
    )
    await client.post(
        "/v1/namespaces/same.com/teams",
        json={"name": "x", "team_did_key": team_did_key},
        auth=auth,
    )

    auth = controller_auth(
        signing_key,
        domain="same.com",
        operation="rotate_team_key",
        name="x",
        expected_team_did_key=team_did_key,
        new_team_did_key=team_did_key,
    )
    resp = await client.post(
        "/v1/namespaces/same.com/teams/x/rotate",
        json={"expected_team_did_key": team_did_key, "new_team_did_key": team_did_key},
        auth=auth,
    )
    assert resp.status_code == 200
    assert resp.json()["key_changed"] is False


# ---------------------------------------------------------------------------
# POST /v1/namespaces/{domain}/teams/{name}/visibility — set visibility
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_set_team_visibility_updates_get_response(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "vis.com")

    team_key, team_pub = generate_keypair()
    team_did_key = did_from_public_key(team_pub)
    auth = controller_auth(
        signing_key,
        domain="vis.com",
        operation="create_team",
        team_did_key=team_did_key,
        name="backend",
    )
    resp = await client.post(
        "/v1/namespaces/vis.com/teams",
        json={"name": "backend", "team_did_key": team_did_key},
        auth=auth,
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["visibility"] == "private"

    auth = controller_auth(
        team_key,
        domain="vis.com",
        operation="set_team_visibility",
        team_name="backend",
        visibility="public",
    )
    resp = await client.post(
        "/v1/namespaces/vis.com/teams/backend/visibility",
        json={"visibility": "public"},
        auth=auth,
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["visibility"] == "public"

    resp = await client.get("/v1/namespaces/vis.com/teams/backend")
    assert resp.status_code == 200
    assert resp.json()["visibility"] == "public"


@pytest.mark.asyncio
async def test_set_team_visibility_is_idempotent(client, controller_identity):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "idempotent.com")

    team_key, team_pub = generate_keypair()
    team_did_key = did_from_public_key(team_pub)
    auth = controller_auth(
        signing_key,
        domain="idempotent.com",
        operation="create_team",
        team_did_key=team_did_key,
        name="backend",
    )
    resp = await client.post(
        "/v1/namespaces/idempotent.com/teams",
        json={"name": "backend", "team_did_key": team_did_key, "visibility": "public"},
        auth=auth,
    )
    assert resp.status_code == 200, resp.text

    auth = controller_auth(
        team_key,
        domain="idempotent.com",
        operation="set_team_visibility",
        team_name="backend",
        visibility="public",
    )
    resp = await client.post(
        "/v1/namespaces/idempotent.com/teams/backend/visibility",
        json={"visibility": "public"},
        auth=auth,
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["visibility"] == "public"


@pytest.mark.asyncio
async def test_set_team_visibility_wrong_signer_returns_403(
    client, controller_identity
):
    signing_key, controller_did = controller_identity
    await _register_namespace(client, signing_key, controller_did, "visfail.com")

    _, team_pub = generate_keypair()
    team_did_key = did_from_public_key(team_pub)
    auth = controller_auth(
        signing_key,
        domain="visfail.com",
        operation="create_team",
        team_did_key=team_did_key,
        name="backend",
    )
    resp = await client.post(
        "/v1/namespaces/visfail.com/teams",
        json={"name": "backend", "team_did_key": team_did_key},
        auth=auth,
    )
    assert resp.status_code == 200, resp.text

    wrong_key, wrong_pub = generate_keypair()
    auth = controller_auth(
        wrong_key,
        domain="visfail.com",
        operation="set_team_visibility",
        team_name="backend",
        visibility="public",
    )
    resp = await client.post(
        "/v1/namespaces/visfail.com/teams/backend/visibility",
        json={"visibility": "public"},
        auth=auth,
    )
    assert resp.status_code == 403

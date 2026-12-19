from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4

import pytest

from awid.did import did_from_public_key, generate_keypair

from conftest import build_signed_headers as _sign
from test_certificates import _signed_certificate_blob


async def _setup_team(client, ns_key, ns_did, domain, team_name):
    headers = _sign(ns_key, ns_did, domain=domain, operation="register")
    resp = await client.post("/v1/namespaces", json={"domain": domain}, headers=headers)
    assert resp.status_code == 200, resp.text

    team_key, team_pub = generate_keypair()
    team_did = did_from_public_key(team_pub)
    headers = _sign(
        ns_key,
        ns_did,
        domain=domain,
        operation="create_team",
        team_did_key=team_did,
        name=team_name,
    )
    resp = await client.post(
        f"/v1/namespaces/{domain}/teams",
        # Public visibility: these tests exercise anonymous reads, which the
        # visibility gate only allows for public teams.
        json={"name": team_name, "team_did_key": team_did, "visibility": "public"},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    return team_key, team_did


async def _register_cert(
    client, team_key, team_did, domain, team_name, alias, *, lifetime="persistent"
):
    _, member_pub = generate_keypair()
    member_did_key = did_from_public_key(member_pub)
    cert_id = str(uuid4())
    headers = _sign(
        team_key,
        team_did,
        domain=domain,
        operation="register_certificate",
        team_name=team_name,
        certificate_id=cert_id,
    )
    resp = await client.post(
        f"/v1/namespaces/{domain}/teams/{team_name}/certificates",
        json={
            "certificate_id": cert_id,
            "member_did_key": member_did_key,
            "alias": alias,
            "lifetime": lifetime,
            "certificate": _signed_certificate_blob(
                team_key,
                certificate_id=cert_id,
                team_id=f"{team_name}:{domain}",
                team_did_key=team_did,
                member_did_key=member_did_key,
                alias=alias,
                lifetime=lifetime,
            ),
        },
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    return cert_id, member_did_key


# ---------------------------------------------------------------------------
# GET /v1/namespaces/{domain}/teams/{name}/certificates
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_certificates(client, controller_identity):
    ns_key, ns_did = controller_identity
    team_key, team_did = await _setup_team(client, ns_key, ns_did, "lc.com", "ops")

    cert1, _ = await _register_cert(
        client, team_key, team_did, "lc.com", "ops", "alice"
    )
    cert2, _ = await _register_cert(client, team_key, team_did, "lc.com", "ops", "bob")

    resp = await client.get("/v1/namespaces/lc.com/teams/ops/certificates")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["certificates"]) == 2
    ids = {c["certificate_id"] for c in body["certificates"]}
    assert ids == {cert1, cert2}


@pytest.mark.asyncio
async def test_list_certificates_active_only(client, controller_identity):
    ns_key, ns_did = controller_identity
    team_key, team_did = await _setup_team(client, ns_key, ns_did, "active.com", "svc")

    cert1, _ = await _register_cert(
        client, team_key, team_did, "active.com", "svc", "alice"
    )
    cert2, _ = await _register_cert(
        client, team_key, team_did, "active.com", "svc", "bob"
    )

    # Revoke cert1
    headers = _sign(
        team_key,
        team_did,
        domain="active.com",
        operation="revoke_certificate",
        team_name="svc",
        certificate_id=cert1,
    )
    resp = await client.post(
        "/v1/namespaces/active.com/teams/svc/certificates/revoke",
        json={"certificate_id": cert1},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text

    # List active only
    resp = await client.get(
        "/v1/namespaces/active.com/teams/svc/certificates?active_only=true"
    )
    assert resp.status_code == 200
    certs = resp.json()["certificates"]
    assert len(certs) == 1
    assert certs[0]["certificate_id"] == cert2

    # List all (includes revoked)
    resp = await client.get("/v1/namespaces/active.com/teams/svc/certificates")
    assert resp.status_code == 200
    assert len(resp.json()["certificates"]) == 2


@pytest.mark.asyncio
async def test_list_certificates_empty(client, controller_identity):
    ns_key, ns_did = controller_identity
    await _setup_team(client, ns_key, ns_did, "empty.lc.com", "web")

    resp = await client.get("/v1/namespaces/empty.lc.com/teams/web/certificates")
    assert resp.status_code == 200
    assert resp.json()["certificates"] == []


# ---------------------------------------------------------------------------
# POST /v1/namespaces/{domain}/teams/{name}/certificates/revoke
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_revoke_certificate(client, controller_identity):
    ns_key, ns_did = controller_identity
    team_key, team_did = await _setup_team(client, ns_key, ns_did, "rev.com", "api")

    cert_id, _ = await _register_cert(
        client, team_key, team_did, "rev.com", "api", "alice"
    )

    headers = _sign(
        team_key,
        team_did,
        domain="rev.com",
        operation="revoke_certificate",
        team_name="api",
        certificate_id=cert_id,
    )
    resp = await client.post(
        "/v1/namespaces/rev.com/teams/api/certificates/revoke",
        json={"certificate_id": cert_id},
        headers=headers,
    )
    assert resp.status_code == 200
    assert resp.json()["revoked"] is True


@pytest.mark.asyncio
async def test_revoke_certificate_not_found(client, controller_identity):
    ns_key, ns_did = controller_identity
    team_key, team_did = await _setup_team(client, ns_key, ns_did, "revnf.com", "api")

    headers = _sign(
        team_key,
        team_did,
        domain="revnf.com",
        operation="revoke_certificate",
        team_name="api",
        certificate_id="nonexistent",
    )
    resp = await client.post(
        "/v1/namespaces/revnf.com/teams/api/certificates/revoke",
        json={"certificate_id": "nonexistent"},
        headers=headers,
    )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_revoke_certificate_already_revoked_returns_409(
    client, controller_identity
):
    ns_key, ns_did = controller_identity
    team_key, team_did = await _setup_team(client, ns_key, ns_did, "revdup.com", "api")

    cert_id, _ = await _register_cert(
        client, team_key, team_did, "revdup.com", "api", "alice"
    )

    headers = _sign(
        team_key,
        team_did,
        domain="revdup.com",
        operation="revoke_certificate",
        team_name="api",
        certificate_id=cert_id,
    )
    resp = await client.post(
        "/v1/namespaces/revdup.com/teams/api/certificates/revoke",
        json={"certificate_id": cert_id},
        headers=headers,
    )
    assert resp.status_code == 200

    headers = _sign(
        team_key,
        team_did,
        domain="revdup.com",
        operation="revoke_certificate",
        team_name="api",
        certificate_id=cert_id,
    )
    resp = await client.post(
        "/v1/namespaces/revdup.com/teams/api/certificates/revoke",
        json={"certificate_id": cert_id},
        headers=headers,
    )
    assert resp.status_code == 409


@pytest.mark.asyncio
async def test_revoke_certificate_wrong_key_returns_403(client, controller_identity):
    ns_key, ns_did = controller_identity
    team_key, team_did = await _setup_team(client, ns_key, ns_did, "revauth.com", "api")

    cert_id, _ = await _register_cert(
        client, team_key, team_did, "revauth.com", "api", "alice"
    )

    wrong_key, wrong_pub = generate_keypair()
    wrong_did = did_from_public_key(wrong_pub)
    headers = _sign(
        wrong_key,
        wrong_did,
        domain="revauth.com",
        operation="revoke_certificate",
        team_name="api",
        certificate_id=cert_id,
    )
    resp = await client.post(
        "/v1/namespaces/revauth.com/teams/api/certificates/revoke",
        json={"certificate_id": cert_id},
        headers=headers,
    )
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_revoke_certificate_no_auth_returns_401(client, controller_identity):
    ns_key, ns_did = controller_identity
    team_key, team_did = await _setup_team(
        client, ns_key, ns_did, "revnoauth.com", "api"
    )

    cert_id, _ = await _register_cert(
        client, team_key, team_did, "revnoauth.com", "api", "alice"
    )

    resp = await client.post(
        "/v1/namespaces/revnoauth.com/teams/api/certificates/revoke",
        json={"certificate_id": cert_id},
    )
    assert resp.status_code == 401


# ---------------------------------------------------------------------------
# GET /v1/namespaces/{domain}/teams/{name}/revocations
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_list_revocations(client, controller_identity):
    ns_key, ns_did = controller_identity
    team_key, team_did = await _setup_team(client, ns_key, ns_did, "revlist.com", "svc")

    cert1, _ = await _register_cert(
        client, team_key, team_did, "revlist.com", "svc", "alice"
    )
    cert2, _ = await _register_cert(
        client, team_key, team_did, "revlist.com", "svc", "bob"
    )

    # Revoke cert1 only
    headers = _sign(
        team_key,
        team_did,
        domain="revlist.com",
        operation="revoke_certificate",
        team_name="svc",
        certificate_id=cert1,
    )
    await client.post(
        "/v1/namespaces/revlist.com/teams/svc/certificates/revoke",
        json={"certificate_id": cert1},
        headers=headers,
    )

    resp = await client.get("/v1/namespaces/revlist.com/teams/svc/revocations")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["revocations"]) == 1
    assert body["revocations"][0]["certificate_id"] == cert1
    assert body["revocations"][0]["revoked_at"] is not None


@pytest.mark.asyncio
async def test_list_revocations_empty(client, controller_identity):
    ns_key, ns_did = controller_identity
    await _setup_team(client, ns_key, ns_did, "revempty.com", "web")

    resp = await client.get("/v1/namespaces/revempty.com/teams/web/revocations")
    assert resp.status_code == 200
    assert resp.json()["revocations"] == []


@pytest.mark.asyncio
async def test_list_revocations_paginates_with_stable_cursor(
    client, controller_identity, awid_db_infra
):
    """aweb-abfo: the revocation list must be completely enumerable.

    Three revocations are forced onto ONE shared revoked_at (the mass-revocation
    shape a team rotation produces) and paged with limit=1: a timestamp-only
    cursor would drop rows at the tie, so this pins the (revoked_at, id) cursor.
    """
    ns_key, ns_did = controller_identity
    team_key, team_did = await _setup_team(client, ns_key, ns_did, "revpage.com", "ops")

    cert_ids = []
    for alias in ("alice", "bob", "carol"):
        cert_id, _ = await _register_cert(
            client, team_key, team_did, "revpage.com", "ops", alias
        )
        cert_ids.append(cert_id)
        headers = _sign(
            team_key,
            team_did,
            domain="revpage.com",
            operation="revoke_certificate",
            team_name="ops",
            certificate_id=cert_id,
        )
        resp = await client.post(
            "/v1/namespaces/revpage.com/teams/ops/certificates/revoke",
            json={"certificate_id": cert_id},
            headers=headers,
        )
        assert resp.status_code == 200, resp.text

    db = awid_db_infra.get_manager("aweb")
    await db.execute(
        "UPDATE {{tables.team_certificates}} SET revoked_at = '2026-08-17T12:00:00+00:00'"
        " WHERE certificate_id = ANY($1::text[])",
        cert_ids,
    )

    seen: list[str] = []
    cursor = None
    pages = 0
    while True:
        url = "/v1/namespaces/revpage.com/teams/ops/revocations?limit=1"
        if cursor:
            url += f"&cursor={cursor}"
        resp = await client.get(url)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert len(body["revocations"]) <= 1
        seen.extend(r["certificate_id"] for r in body["revocations"])
        pages += 1
        assert pages <= 10, "cursor did not terminate"
        if not body["has_more"]:
            assert body["next_cursor"] is None
            break
        assert body["next_cursor"]
        cursor = body["next_cursor"]

    assert sorted(seen) == sorted(cert_ids)
    assert len(seen) == len(set(seen)), "cursor produced duplicates"

    # Default call (no pagination params) still returns the complete short list
    # with an explicit not-truncated signal.
    resp = await client.get("/v1/namespaces/revpage.com/teams/ops/revocations")
    body = resp.json()
    assert sorted(r["certificate_id"] for r in body["revocations"]) == sorted(cert_ids)
    assert body["has_more"] is False

    # A malformed cursor is a 400, not a silent full restart.
    resp = await client.get(
        "/v1/namespaces/revpage.com/teams/ops/revocations?cursor=%25%25not-b64"
    )
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_list_revocations_no_limit_default_is_legacy_page_size(
    client, controller_identity, awid_db_infra
):
    """A legacy client sends no limit and reads the first page as complete.
    The no-limit page must stay 1000 rows (the pre-pagination size), never the
    shared 50-row default — shrinking it would make legacy truncation worse."""
    ns_key, ns_did = controller_identity
    await _setup_team(client, ns_key, ns_did, "revbulk.com", "ops")

    db = awid_db_infra.get_manager("aweb")
    team_row = await db.fetch_one(
        "SELECT team_uuid FROM {{tables.teams}} WHERE domain = 'revbulk.com' AND name = 'ops'"
    )
    await db.execute(
        """
        INSERT INTO {{tables.team_certificates}}
            (team_uuid, certificate_id, member_did_key, alias, issued_at, revoked_at)
        SELECT $1, 'bulk-' || n, 'did:key:zBulk', 'bulk-' || n,
               NOW(), '2026-08-17T12:00:00+00:00'::timestamptz
        FROM generate_series(1, 1050) AS n
        """,
        team_row["team_uuid"],
    )

    resp = await client.get("/v1/namespaces/revbulk.com/teams/ops/revocations")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["revocations"]) == 1000
    assert body["has_more"] is True
    assert body["next_cursor"]

    # The cursor reaches the rows past the legacy page, shared timestamp and all.
    resp = await client.get(
        f"/v1/namespaces/revbulk.com/teams/ops/revocations?cursor={body['next_cursor']}"
    )
    assert resp.status_code == 200
    tail = resp.json()
    assert len(tail["revocations"]) == 50
    assert tail["has_more"] is False
    all_ids = {r["certificate_id"] for r in body["revocations"]} | {
        r["certificate_id"] for r in tail["revocations"]
    }
    assert len(all_ids) == 1050

"""A signed write spends its signer's budget; any other spends its address's."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from awid import ratelimit
from awid.did import (
    did_from_public_key,
    generate_keypair,
    stable_id_from_did_key,
)
from awid.e2ee_keys import build_encryption_key_assertion
from awid.log import identity_state_hash, log_entry_payload, sha256_hex
from awid.ratelimit import (
    MemoryFixedWindowRateLimiter,
    NoOpRateLimiter,
    RedisFixedWindowRateLimiter,
)
from awid.signing import sign_message

from conftest import build_signed_headers as _sign
from id_tree_support import at, certificate, certificate_id, did_aw
from test_certificate_lifecycle import _register_cert, _setup_team
from test_id_certificate_registration import _enroll_normal_tree, tree  # noqa: F401
from test_main import _new_registration
from test_team_server_record import _record_fields, _server_path, _signed_record

DOMAIN = "office.example.com"


def _limits(monkeypatch, app, bucket, *, address, signer):
    """A fresh real limiter, with ``bucket``'s two hourly limits."""
    monkeypatch.setitem(ratelimit._BUCKET_DEFAULTS, bucket, (address, 3600))
    monkeypatch.setitem(ratelimit._BUCKET_DEFAULTS, f"{bucket}_signer", (signer, 3600))
    monkeypatch.setattr(ratelimit.time, "time", lambda: 1800000000.0)
    limiter = MemoryFixedWindowRateLimiter()
    monkeypatch.setattr(app.state, "rate_limiter", limiter)
    return limiter


def _spent(limiter) -> dict[str, int]:
    """The hits each ``bucket:key`` holds, leaving out those taken back."""
    return {name: entry[1] for name, entry in limiter._counts.items() if entry[1]}


def _address_spent(limiter) -> list[str]:
    return [name for name in _spent(limiter) if "_signer:" not in name]


async def _try_certificate(client, team_key, team_did, team):
    """The response to one registration, whatever it is."""
    certificate = str(uuid4())
    return await client.post(
        f"/v1/namespaces/{DOMAIN}/teams/{team}/certificates",
        json={
            "certificate_id": certificate,
            "member_did_key": team_did,
            "alias": "member",
            "lifetime": "persistent",
            "certificate": "",
        },
        headers=_sign(
            team_key,
            team_did,
            domain=DOMAIN,
            operation="register_certificate",
            team_name=team,
            certificate_id=certificate,
        ),
    )


@pytest.mark.asyncio
async def test_a_teams_signed_writes_spend_its_own_budget_and_not_the_addresss(
    client, controller_identity, monkeypatch
):
    app = client._transport.app
    app.state.rate_limiter = NoOpRateLimiter()
    ops = await _setup_team(client, *controller_identity, DOMAIN, "ops")
    other_key, other_public = generate_keypair()
    other_did = did_from_public_key(other_public)
    created = await client.post(
        f"/v1/namespaces/{DOMAIN}/teams",
        json={"name": "web", "team_did_key": other_did},
        headers=_sign(
            *controller_identity,
            domain=DOMAIN,
            operation="create_team",
            team_did_key=other_did,
            name="web",
        ),
    )
    assert created.status_code == 200, created.text
    limiter = _limits(monkeypatch, app, "certificate_register", address=2, signer=4)

    for attempt in range(4):
        await _register_cert(client, *ops, DOMAIN, "ops", f"member-{attempt}")
    assert _address_spent(limiter) == []
    refused = await _try_certificate(client, *ops, "ops")
    assert refused.status_code == 429, refused.text
    assert refused.headers["X-RateLimit-Limit"] == "4"
    # Past its budget the team's requests are its address's, whose limit holds.
    assert len(_address_spent(limiter)) == 1
    refused = await _try_certificate(client, *ops, "ops")
    assert refused.headers["X-RateLimit-Limit"] == "4"
    refused = await _try_certificate(client, *ops, "ops")
    assert refused.status_code == 429, refused.text
    assert refused.headers["X-RateLimit-Limit"] == "2"
    limiter._counts.pop(_address_spent(limiter)[0])

    # Another team behind the same address is not slowed by the first.
    await _register_cert(client, other_key, other_did, DOMAIN, "web", "member")


@pytest.mark.asyncio
async def test_writes_nobody_vouched_for_are_limited_by_address(
    client, controller_identity, monkeypatch
):
    app = client._transport.app
    app.state.rate_limiter = NoOpRateLimiter()
    await _setup_team(client, *controller_identity, DOMAIN, "ops")
    limiter = _limits(monkeypatch, app, "certificate_register", address=2, signer=9)
    stranger, public = generate_keypair()

    answers = [
        await _try_certificate(client, stranger, did_from_public_key(public), "ops"),
        await client.post(
            f"/v1/namespaces/{DOMAIN}/teams/ops/certificates",
            json={"certificate_id": str(uuid4()), "member_did_key": "x", "alias": "x"},
        ),
        await _try_certificate(client, stranger, did_from_public_key(public), "ops"),
    ]

    assert [answer.status_code for answer in answers][0] == 403
    assert answers[2].status_code == 429, answers[2].text
    assert all("_signer:" not in name for name in _spent(limiter))


@pytest.mark.asyncio
async def test_a_signed_write_refused_for_its_content_still_spends_the_signers_budget(
    client, controller_identity, monkeypatch
):
    app = client._transport.app
    app.state.rate_limiter = NoOpRateLimiter()
    ops = await _setup_team(client, *controller_identity, DOMAIN, "ops")
    limiter = _limits(monkeypatch, app, "certificate_register", address=9, signer=9)

    refused = await _try_certificate(client, *ops, "ops")

    assert refused.status_code == 422, refused.text
    assert _address_spent(limiter) == []
    assert list(_spent(limiter).values()) == [1]


@pytest.mark.asyncio
async def test_the_namespace_controllers_writes_spend_the_namespaces_budget(
    client, controller_identity, monkeypatch
):
    app = client._transport.app
    app.state.rate_limiter = NoOpRateLimiter()
    await _setup_team(client, *controller_identity, DOMAIN, "ops")
    key, body = _new_registration()
    assert (await client.post("/v1/did", json=body)).status_code == 200
    limiter = MemoryFixedWindowRateLimiter()
    monkeypatch.setattr(app.state, "rate_limiter", limiter)
    address = f"/v1/namespaces/{DOMAIN}/addresses"

    def headers(operation, **extra):
        return _sign(*controller_identity, domain=DOMAIN, operation=operation, **extra)

    new_team = did_from_public_key(generate_keypair()[1])
    writes = [
        (
            "team_create",
            "POST",
            f"/v1/namespaces/{DOMAIN}/teams",
            {"name": "web", "team_did_key": new_team},
            headers("create_team", team_did_key=new_team, name="web"),
        ),
        (
            "team_delete",
            "DELETE",
            f"/v1/namespaces/{DOMAIN}/teams/web",
            None,
            headers("delete_team", team_name="web"),
        ),
        (
            "address_register",
            "POST",
            address,
            {
                "name": "alice",
                "did_aw": body["did_aw"],
                "current_did_key": body["new_did_key"],
            },
            headers("register_address", name="alice"),
        ),
        (
            "address_update",
            "PUT",
            f"{address}/alice",
            {},
            headers("update_address", name="alice"),
        ),
        (
            "address_reassign",
            "POST",
            f"{address}/alice/reassign",
            {"did_aw": body["did_aw"], "current_did_key": body["new_did_key"]},
            headers("reassign_address", name="alice"),
        ),
        (
            "address_delete",
            "DELETE",
            f"{address}/alice",
            None,
            headers("delete_address", name="alice"),
        ),
        (
            "namespace_update",
            "PATCH",
            f"/v1/namespaces/{DOMAIN}",
            {"default_delivery_origin": "https://mail.example.com"},
            headers(
                "update_namespace", default_delivery_origin="https://mail.example.com"
            ),
        ),
        (
            "namespace_delete",
            "DELETE",
            f"/v1/namespaces/{DOMAIN}",
            None,
            headers("delete_namespace"),
        ),
    ]
    for bucket, method, path, content, signed in writes:
        response = await client.request(method, path, json=content, headers=signed)
        assert response.status_code == 200, (bucket, response.text)
        assert _spent(limiter)[f"{bucket}_signer:namespace:{DOMAIN}"] == 1
        assert _address_spent(limiter) == [], bucket


def _rotation(key, registration):
    """The signed rotation of a freshly registered identity to a new key."""
    new_did = did_from_public_key(generate_keypair()[1])
    did, old_did = registration["did_aw"], registration["new_did_key"]
    fields = {
        "operation": "rotate_key",
        "new_did_key": new_did,
        "seq": 2,
        "prev_entry_hash": sha256_hex(
            log_entry_payload(
                did_aw=did,
                seq=1,
                operation="register_did",
                previous_did_key=None,
                new_did_key=old_did,
                prev_entry_hash=None,
                state_hash=registration["state_hash"],
                authorized_by=old_did,
                timestamp=registration["timestamp"],
            )
        ),
        "state_hash": identity_state_hash(did_aw=did, current_did_key=new_did),
        "authorized_by": old_did,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    payload = log_entry_payload(did_aw=did, previous_did_key=old_did, **fields)
    return {**fields, "signature": sign_message(key, payload)}


@pytest.mark.asyncio
async def test_an_identitys_own_writes_spend_its_budget(client, monkeypatch):
    app = client._transport.app
    key, body = _new_registration()
    did = body["did_aw"]
    limiter = MemoryFixedWindowRateLimiter()
    monkeypatch.setattr(app.state, "rate_limiter", limiter)
    # Any key can register itself, so a registration is its address's.
    assert (await client.post("/v1/did", json=body)).status_code == 200
    assert len(_address_spent(limiter)) == 1
    limiter._counts.clear()

    assertion = build_encryption_key_assertion(
        signing_key=key,
        identity_did=body["new_did_key"],
        identity_stable_id=did,
        encryption_public_key=b"\x01" * 32,
        custody="self",
    )
    path = f"/v1/did/{did}/encryption-key"
    assert (await client.post(path, json=assertion)).status_code == 200
    assert _spent(limiter) == {f"did_encryption_key_publish_signer:{did}": 1}

    # The assertion is public: whoever resends it, however its signature is
    # spelled, spends their own address's. So does an older one for its key.
    older = build_encryption_key_assertion(
        signing_key=key,
        identity_did=body["new_did_key"],
        identity_stable_id=did,
        encryption_public_key=b"\x01" * 32,
        custody="self",
        now=datetime.now(timezone.utc) - timedelta(hours=1),
    )
    respelled = {**assertion, "signature": assertion["signature"] + "=="}
    renamed = {**assertion, "encryption_key_id": assertion["encryption_key_id"] + " "}
    for resent in (assertion, respelled, renamed, older, assertion):
        response = await client.post(path, json=resent)
        assert response.status_code == 200, response.text
        assert _spent(limiter)[f"did_encryption_key_publish_signer:{did}"] == 1
    assert len(_address_spent(limiter)) == 1
    limiter._counts.clear()

    rotated = await client.put(f"/v1/did/{did}", json=_rotation(key, body))
    assert rotated.status_code == 200, rotated.text
    assert _spent(limiter) == {f"did_update_signer:{did}": 1}


@pytest.mark.asyncio
async def test_resending_a_published_server_record_does_not_spend_the_teams_budget(
    client, controller_identity, monkeypatch
):
    app = client._transport.app
    app.state.rate_limiter = NoOpRateLimiter()
    team_key, team_did = await _setup_team(client, *controller_identity, DOMAIN, "ops")
    limiter = MemoryFixedWindowRateLimiter()
    monkeypatch.setattr(app.state, "rate_limiter", limiter)
    record = _signed_record(
        team_key,
        **_record_fields(
            {"team_id": f"ops:{DOMAIN}"}, team_did, issued_at="2026-01-20T10:00:00Z"
        ),
    )

    for resent in range(3):
        response = await client.put(_server_path(DOMAIN, "ops"), json=record)
        assert response.status_code == 200, response.text
        spent = _spent(limiter)
        assert sum(n for name, n in spent.items() if "_signer:team:" in name) == 1
        assert sum(n for name, n in spent.items() if "_signer:" not in name) == resent


@pytest.mark.asyncio
async def test_identity_certificates_spend_their_issuers_budget(tree, monkeypatch):  # noqa: F811
    limiter = MemoryFixedWindowRateLimiter()
    monkeypatch.setattr(tree.client.app.state, "rate_limiter", limiter)

    await _enroll_normal_tree(tree)

    # alice issued bob and the agent. The four certificates the namespace issued
    # (alice's is sent again before each of hers) are their address's.
    spent = _spent(limiter)
    assert spent.pop(f"id_certificate_register_signer:{did_aw('alice')}") == 2
    assert list(spent.values()) == [4]
    assert all(name.startswith("id_certificate_register:") for name in spent)

    # bob's certificate sent again is bob's request, not alice's.
    bob = [certificate("alice"), certificate("bob")]
    again = await tree.register(bob)
    assert again.status_code == 200, again.text
    assert _spent(limiter)[f"id_certificate_register_signer:{did_aw('alice')}"] == 2

    for actor, subject, signer in (
        ("global_agent", "global-agent", did_aw("global_agent")),
        ("alice", "bob", did_aw("alice")),
        ("root", "alice", "namespace:example.com"),
    ):
        limiter._counts.clear()
        revoked = await tree.revoke(
            actor,
            subject.replace("-", "_"),
            expected_head=certificate_id(subject),
            when=at("2026-10-26T00:20:00Z"),
        )
        assert revoked.status_code == 200, revoked.text
        assert _spent(limiter) == {f"id_certificate_revoke_signer:{signer}": 1}


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", ["memory", "redis"])
async def test_a_hit_is_taken_back_only_from_the_window_it_was_made_in(
    backend, fake_redis, monkeypatch
):
    now = 1800000000.0
    monkeypatch.setattr(ratelimit.time, "time", lambda: now)
    limiter = (
        MemoryFixedWindowRateLimiter()
        if backend == "memory"
        else RedisFixedWindowRateLimiter(redis=fake_redis)
    )
    window = {"bucket": "b", "key": "k", "window_seconds": 60}
    first = await limiter.hit(limit=2, **window)
    assert first.remaining == 1
    await limiter.release(reset_epoch_seconds=first.reset_epoch_seconds, **window)
    again = await limiter.hit(limit=2, **window)
    assert again.remaining == 1

    now += 60
    later = await limiter.hit(limit=2, **window)
    await limiter.release(reset_epoch_seconds=again.reset_epoch_seconds, **window)
    assert later.remaining == 1
    assert (await limiter.hit(limit=2, **window)).remaining == 0


@pytest.mark.asyncio
async def test_taking_back_a_hit_from_an_expired_window_leaves_no_allowance(fake_redis):
    limiter = RedisFixedWindowRateLimiter(redis=fake_redis)
    await limiter.release(
        bucket="b", key="k", window_seconds=60, reset_epoch_seconds=1800000060
    )
    assert fake_redis._counts == {}

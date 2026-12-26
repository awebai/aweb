"""Signed revoke compatibility and allocation boundaries for the standing feed migration."""

from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient

from awid_service.main import create_app
from awid_service.standing_feed import StandingFeedUnavailableError, read_signed_range
from conftest import (
    CONTROLLER_ORIGIN,
    _awid_db_infra,
    controller_keypair,
    send_controller_request,
)
from test_team_server_rotation import BASE, register_certificate
from test_namespaces import (
    _register_certificate,
    _register_namespace,
    _revoke_certificate,
)
from test_standing_feed_ranges import feed_signing_config as feed_signing_config
from test_standing_feed_transactions import _entries, _revoke, _standing_handle
from test_team_recreation_revocations import (
    _certificate_status,
    _create_team_with_key,
    _delete_team,
)


_LAST_POSITION = 2**63 - 1


async def _certificate_row(db, certificate_id):
    row = await db.fetch_one(
        """
        SELECT * FROM {{tables.team_certificates}} WHERE certificate_id = $1
        """,
        certificate_id,
    )
    assert row is not None
    return dict(row)


async def leave_pre_feed_certificate_handle_unset(db, certificate_id):
    # unreachable-state: current registration creates a handle; pre-feed rows entered migration 020 without one.
    await db.execute(
        """
        UPDATE {{tables.team_certificates}} SET standing_handle = NULL
        WHERE certificate_id = $1
        """,
        certificate_id,
    )


@pytest.mark.asyncio
async def test_signed_revoke_at_exhaustion_leaves_authority_and_feed_untouched(
    controller_app,
):
    env = controller_app
    last_id = (await register_certificate(env))["certificate_id"]
    refused_id = (await register_certificate(env))["certificate_id"]
    # unreachable-state: seed the penultimate BIGINT position without replaying 2^63 appends
    await env.db.execute(
        "UPDATE {{tables.standing_feed_head}} SET position = $1 WHERE singleton",
        _LAST_POSITION - 1,
    )

    last = await _revoke(env, last_id)
    assert last.status_code == 200, last.text
    entries = await _entries(env.db)
    assert entries == [(_LAST_POSITION, await _standing_handle(env.db, last_id))]
    certificate = await _certificate_row(env.db, refused_id)
    head = await env.db.fetch_value(
        "SELECT position FROM {{tables.standing_feed_head}} WHERE singleton"
    )
    assert certificate["revoked_at"] is None
    assert head == _LAST_POSITION

    refused = await _revoke(env, refused_id)
    assert refused.status_code == 503, refused.text
    assert refused.json()["detail"] == "Standing feed position unavailable"
    assert await _certificate_row(env.db, refused_id) == certificate
    assert (
        await env.db.fetch_value(
            "SELECT position FROM {{tables.standing_feed_head}} WHERE singleton"
        )
        == head
    )
    assert await _entries(env.db) == entries

    # The synthetic jump also witnesses refusal to sign an incomplete prefix.
    with pytest.raises(StandingFeedUnavailableError, match="Incomplete"):
        await read_signed_range(
            env.db,
            issuer="https://registry.example",
            signing_key=bytes(32),
            after=_LAST_POSITION - 2,
            limit=2,
        )


@pytest.mark.asyncio
async def test_signed_revoke_of_a_pre_migration_certificate_needs_no_append(
    controller_app,
):
    env = controller_app
    certificate_id = (await register_certificate(env))["certificate_id"]
    await leave_pre_feed_certificate_handle_unset(env.db, certificate_id)
    prior = await _certificate_row(env.db, certificate_id)
    entries = await _entries(env.db)
    head = await env.db.fetch_value(
        "SELECT position FROM {{tables.standing_feed_head}} WHERE singleton"
    )
    assert prior["standing_handle"] is None and prior["revoked_at"] is None

    revoked = await _revoke(env, certificate_id)
    assert revoked.status_code == 200, revoked.text
    answer = revoked.json()
    assert answer.pop("revoked_at")
    assert answer == {"revoked": True, "certificate_id": certificate_id, "keys": []}
    after = await _certificate_row(env.db, certificate_id)
    assert after.pop("revoked_at") is not None
    del prior["revoked_at"]
    assert prior.pop("revoked_domain") is None
    assert prior.pop("revoked_team_name") is None
    assert after.pop("revoked_domain") == "local"
    assert after.pop("revoked_team_name") == "base"
    assert prior.pop("revocation_position") is None
    assert after.pop("revocation_position") == 1
    assert after == prior
    assert (
        await env.db.fetch_value(
            "SELECT position FROM {{tables.standing_feed_head}} WHERE singleton"
        )
        == head
    )
    assert await _entries(env.db) == entries


@pytest.mark.asyncio
async def test_missing_feed_head_keeps_successful_certificate_fetch(
    feed_signing_config, controller_app
):
    env = controller_app
    member = controller_keypair()
    team_key, team_did = env.team
    certificate_id = str(uuid4())
    await _register_certificate(
        env.client,
        team_key,
        team_did,
        "local",
        "base",
        certificate_id,
        member_did_key=member[1],
        lifetime="local",
    )
    persisted = await _certificate_row(env.db, certificate_id)
    assert persisted["standing_handle"] is not None

    async def fetch():
        return await send_controller_request(
            env,
            "GET",
            f"{BASE}/certificates/{certificate_id}",
            {"domain": "local", "operation": "read_team", "name": "base"},
            signer=member,
        )

    before = await fetch()
    assert before.status_code == 200, before.text
    assert before.json()["standing"]["cut"] == "0"
    # unreachable-state: migration creates the singleton and product routes never remove it.
    await env.db.execute("DELETE FROM {{tables.standing_feed_head}}")

    response = await fetch()
    assert response.status_code == 200, response.text
    assert response.json()["certificate"] == persisted["certificate"]
    assert "standing" not in response.json()


@pytest.mark.asyncio
async def test_a_recreated_team_reports_the_earliest_revocation(
    shared_test_pool, fake_redis
):
    async with _awid_db_infra(shared_test_pool, run_migrations=True) as infra:
        db = infra.get_manager("aweb")
        app = create_app(db_infra=infra, redis=fake_redis)
        app.state.awid_public_origins = (CONTROLLER_ORIGIN,)
        ns_key, ns_did = controller_keypair()
        team_key, team_did = controller_keypair()
        cert_id = str(uuid4())

        async with (
            app.router.lifespan_context(app),
            AsyncClient(
                transport=ASGITransport(app=app), base_url=CONTROLLER_ORIGIN
            ) as client,
        ):
            await _register_namespace(client, ns_key, ns_did, "local")
            for _ in range(2):
                await _create_team_with_key(
                    client, ns_key, ns_did, "local", "base", team_did
                )
                await _register_certificate(
                    client, team_key, team_did, "local", "base", cert_id
                )
                await _revoke_certificate(
                    client, team_key, team_did, "local", "base", cert_id
                )
                await _delete_team(client, ns_key, ns_did, "local", "base")
            earliest = await db.fetch_value(
                "SELECT MIN(revoked_at) FROM {{tables.team_certificates}} WHERE certificate_id = $1",
                cert_id,
            )
            assert earliest is not None

            await _create_team_with_key(
                client, ns_key, ns_did, "local", "base", team_did
            )
            await _register_certificate(
                client, team_key, team_did, "local", "base", cert_id
            )
            status = await _certificate_status(client, "local", "base", cert_id)
            assert status["status"] == "revoked"
            assert status["revoked_at"] == earliest.isoformat()

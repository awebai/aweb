"""Signed revoke compatibility and allocation boundaries for the standing feed migration."""

import pytest

from awid_service.standing_feed import StandingFeedUnavailableError, read_signed_range
from test_attestation_record_routes import register_certificate
from test_standing_feed_transactions import _entries, _revoke, _standing_handle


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
    # unreachable-state: reproduce a previously registered row left null by the standing feed migration
    await env.db.execute(
        """
        UPDATE {{tables.team_certificates}} SET standing_handle = NULL
        WHERE certificate_id = $1
        """,
        certificate_id,
    )
    prior = await _certificate_row(env.db, certificate_id)
    entries = await _entries(env.db)
    head = await env.db.fetch_value(
        "SELECT position FROM {{tables.standing_feed_head}} WHERE singleton"
    )
    assert prior["standing_handle"] is None and prior["revoked_at"] is None

    revoked = await _revoke(env, certificate_id)
    assert revoked.status_code == 200, revoked.text
    assert revoked.json() == {"revoked": True, "certificate_id": certificate_id}
    after = await _certificate_row(env.db, certificate_id)
    assert after.pop("revoked_at") is not None
    del prior["revoked_at"]
    assert after == prior
    assert (
        await env.db.fetch_value(
            "SELECT position FROM {{tables.standing_feed_head}} WHERE singleton"
        )
        == head
    )
    assert await _entries(env.db) == entries

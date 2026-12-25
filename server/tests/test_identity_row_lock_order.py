"""An identity's agent rows are locked in agent_id order by every writer.

An inbound-mode change and every send lock them so (aweb/inbound_modes.py). A
connect or a projection refresh that took its own row first and the others
later was aborted as a deadlock when its own ID was the greater. Each test
holds the lower row, waits until PostgreSQL reports the other writer blocked by
it, and then takes the rows the way a mode change does.
"""

from __future__ import annotations

import asyncio
from uuid import UUID

import pytest
from nacl.signing import SigningKey

from aweb.identity_binding import IdentityBinding, refresh_projection_binding
from aweb.inbound_modes import set_identity_inbound_mode
from awid.identity_observation import IdentityKind
from messaging_actor_support import (
    _certify_kind,
    admit_messaging_actor,
    admit_privacy_actor,
    register_messaging_team,
)
from test_dashboard_privacy import TEAM, privacy_app  # noqa: F401
from test_person_inbound_default import _connect_again

__all__ = ["privacy_app"]


async def _lock(tx, agent_id):
    await tx.fetch_value(
        "SELECT 1 FROM {{tables.agents}} WHERE agent_id = $1 FOR UPDATE", agent_id
    )


async def _while_holding(env, row, writer, then):
    """Lock row, start writer, and once it waits for that lock run then."""
    async with asyncio.timeout(60):
        async with env.db.transaction() as tx:
            await _lock(tx, row)
            holder = await tx.fetch_value("SELECT pg_backend_pid()")
            running = asyncio.create_task(writer)
            while not await env.db.fetch_value(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity"
                " WHERE datname = current_database()"
                " AND $1::int = ANY(pg_blocking_pids(pid)))",
                holder,
            ):
                assert not running.done(), "the writer never needed the held row"
                await asyncio.sleep(0.01)
            await then(tx)
        return await running


@pytest.mark.asyncio
async def test_a_first_verified_connect_and_a_mode_change_do_not_deadlock(privacy_app):
    env = privacy_app
    first = await admit_privacy_actor(
        env,
        "bob",
        member_alias="dana",
        address="example.test/dana",
        new_identity=True,
    )
    second_team = "second:example.test"
    await register_messaging_team(env, team_id=second_team)
    second = await admit_messaging_actor(
        env, alias="dana", team_id=second_team, existing_identity=first.registered
    )
    await _certify_kind(
        env,
        kind=IdentityKind.HUMAN,
        stable_id=first.stable_id,
        key=SigningKey(first.sk),
    )
    rows = {
        first.id: (first.registered, TEAM),
        UUID(second.agent_id): (second, second_team),
    }
    lower, greater = sorted(rows)
    actor, team = rows[greater]
    actor = type(first)(
        sk=actor.signing_key, did=actor.did_key, certificate=actor.certificate
    )

    connected = await _while_holding(
        env,
        lower,
        _connect_again(env, actor, team),
        lambda tx: set_identity_inbound_mode(tx, first.stable_id, "contacts_only"),
    )

    assert connected["agent_id"] == str(greater)
    modes = await env.db.fetch_all(
        "SELECT inbound_mode FROM {{tables.agents}} WHERE did_aw = $1", first.stable_id
    )
    # The mode the person chose while the connect waited is the one that stays.
    assert [row["inbound_mode"] for row in modes] == ["contacts_only"] * 2


@pytest.mark.asyncio
async def test_a_refresh_takes_its_own_row_in_order_with_those_it_clears(privacy_app):
    env = privacy_app
    actors = [
        await admit_privacy_actor(env, alias, address=f"example.test/{alias}")
        for alias in ("alice", "bob")
    ]
    own, other = sorted(actors, key=lambda actor: actor.id)

    # The refresh clears the other row's verification and writes its own.
    await _while_holding(
        env,
        own.id,
        refresh_projection_binding(
            env.db,
            agent_id=own.id,
            did_key=own.did,
            binding=IdentityBinding(did_aw=other.stable_id, fresh_observation=True),
        ),
        lambda tx: _lock(tx, other.id),
    )

    verified = await env.db.fetch_all(
        "SELECT agent_id FROM {{tables.agents}}"
        " WHERE did_aw = $1 AND did_aw_verified_key IS NOT NULL",
        other.stable_id,
    )
    assert [row["agent_id"] for row in verified] == [own.id]

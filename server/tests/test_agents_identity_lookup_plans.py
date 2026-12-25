"""Identity lookups on agents reach their rows through an index (aweb-aegq.4.24).

Three product statements select agents by an identity the table had no index
for, so each read every row: the projection refresh that clears another
key's verification of a did:aw (every fresh identity observation), the
liveness reads by live DID (every chat and mail send), and the human
succession lookup. Measured on a seeded database (200 teams, 20,000 agents):
a sequential scan of 412 pages each. Here the statements the product runs are
recorded and planned with sequential scans disabled, in the custom and the
generic plan: a statement with no usable index still scans, so each must read
agents through the index made for it.
"""

from __future__ import annotations

import json
from uuid import uuid4

import pytest
from pgdbm import AsyncDatabaseManager
from pgdbm.core import TransactionManager

from awid.identity_observation import IdentityKind
from aweb.identity_binding import IdentityBinding, refresh_projection_binding
from messaging_actor_support import admit_messaging_actor, register_messaging_team
from test_dashboard_privacy import TEAM, privacy_stack

DOMAIN = TEAM.split(":", 1)[1]
_METHODS = ("execute", "fetch_all", "fetch_one", "fetch_val", "fetch_value")


class _Recorded:
    """The agents statements the product runs while recording, with their args."""

    def __init__(self, monkeypatch, marker):
        self.recording = False
        self.statements = []
        for cls in (AsyncDatabaseManager, TransactionManager):
            for name in _METHODS:
                if not hasattr(cls, name):
                    continue

                def wrap(original):
                    async def observed(manager, sql, *args, **kwargs):
                        if self.recording and marker in " ".join(sql.split()):
                            self.statements.append((sql, args))
                        return await original(manager, sql, *args, **kwargs)

                    return observed

                monkeypatch.setattr(cls, name, wrap(getattr(cls, name)))


async def _literal(db, value):
    if isinstance(value, list):
        return await db.fetch_value("SELECT quote_literal($1::text[])", value)
    return await db.fetch_value("SELECT quote_literal($1::text)", str(value))


def _nodes(plan):
    yield plan
    for child in plan.get("Plans", []):
        yield from _nodes(child)


async def _plans(db, sql, args):
    """The custom and generic plans of sql, sequential scans disabled."""
    literals = [await _literal(db, arg) for arg in args]
    async with db.transaction() as tx:
        await tx.execute("SET LOCAL enable_seqscan = off")
        await tx.execute("SET LOCAL plan_cache_mode = force_custom_plan")
        custom = await tx.fetch_value(  # nonliteral-call: EXPLAIN of a recorded product statement
            "EXPLAIN (FORMAT JSON) " + sql, *args
        )
        await tx.execute("SET LOCAL plan_cache_mode = force_generic_plan")
        await tx.execute(  # nonliteral-call: PREPARE a recorded product statement
            "PREPARE agents_plan AS " + sql
        )
        try:
            generic = (
                await tx.fetch_value(  # nonliteral-call: EXPLAIN EXECUTE of agents_plan
                    "EXPLAIN (FORMAT JSON) EXECUTE agents_plan"
                    + (f"({', '.join(literals)})" if literals else "")
                )
            )
        finally:
            await tx.execute("DEALLOCATE agents_plan")
    return {
        mode: (json.loads(plan) if isinstance(plan, str) else plan)[0]["Plan"]
        for mode, plan in (("custom", custom), ("generic", generic))
    }


async def _assert_reads_agents_by(db, recorded, index):
    assert recorded, "the product ran no matching statement"
    for sql, args in recorded:
        for mode, plan in (await _plans(db, sql, args)).items():
            nodes = list(_nodes(plan))
            scans = [
                n
                for n in nodes
                if n.get("Relation Name") == "agents" and n["Node Type"] == "Seq Scan"
            ]
            probes = [n for n in nodes if n.get("Index Name") == index]
            outline = [
                (n["Node Type"], n.get("Relation Name"), n.get("Index Name"))
                for n in nodes
            ]
            assert not scans, (mode, " ".join(sql.split()), outline)
            assert probes and all("Index Cond" in n for n in probes), (
                mode,
                " ".join(sql.split()),
                outline,
            )


async def _admit(env, alias, *, human=False):
    return await admit_messaging_actor(
        env,
        alias=alias,
        team_id=TEAM,
        address=f"{DOMAIN}/{alias}",
        kind=IdentityKind.HUMAN if human else IdentityKind.UNKNOWN,
    )


def _prefix():
    return "p" + uuid4().hex[:8]


@pytest.mark.asyncio
async def test_the_liveness_reads_select_agents_by_live_did(
    shared_test_pool, monkeypatch
):
    from aweb.messaging.mail_routing import (
        _require_live_mail_participant,
        require_live_mail_participants,
    )

    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        prefix = _prefix()
        actors = [
            await _admit(env, f"{prefix}-amber"),
            await _admit(env, f"{prefix}-bravo", human=True),
        ]
        participants = [
            {"did": actor.stable_id, "alias": actor.address, "agent_id": actor.agent_id}
            for actor in actors
        ]
        recorded = _Recorded(monkeypatch, "THEN NULLIF(did_aw,'') END, did_key)")
        recorded.recording = True
        await _require_live_mail_participant(env.infra, participants[0], {})
        await require_live_mail_participants(env.infra, participants, {})
        recorded.recording = False
        assert len(recorded.statements) == 2
        await _assert_reads_agents_by(
            env.db, recorded.statements, "idx_agents_live_did"
        )


@pytest.mark.asyncio
async def test_the_projection_refresh_clears_by_verified_did_aw(
    shared_test_pool, monkeypatch
):
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        actor = await _admit(env, f"{_prefix()}-amber")
        recorded = _Recorded(monkeypatch, "SET did_aw_verified_key=NULL")
        recorded.recording = True
        await refresh_projection_binding(
            env.db,
            agent_id=actor.agent_id,
            did_key=actor.did_key,
            binding=IdentityBinding(
                did_aw="did:aw:z6MkPlanCheckVerifiedProjection",
                fresh_observation=True,
            ),
        )
        recorded.recording = False
        assert len(recorded.statements) == 1
        await _assert_reads_agents_by(
            env.db, recorded.statements, "idx_agents_verified_did_aw"
        )


@pytest.mark.asyncio
async def test_the_succession_lookup_reads_agents_by_key_or_verified_did_aw(
    shared_test_pool, monkeypatch
):
    from aweb.messaging.participant_succession import (
        succeed_local_human_participant_on,
    )
    from aweb.service_errors import ValidationError

    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        recorded = _Recorded(monkeypatch, "WHERE did_key=$1 OR (did_aw=$1")
        recorded.recording = True
        # An unknown predecessor is refused after the lookup ran.
        with pytest.raises(ValidationError, match="unaddressed retired local human"):
            async with env.db.transaction() as tx:
                await succeed_local_human_participant_on(
                    tx,
                    predecessor_did="did:aw:z6MkPlanCheckPredecessor",
                    successor_did="did:aw:z6MkPlanCheckSuccessor",
                )
        recorded.recording = False
        assert len(recorded.statements) == 1
        await _assert_reads_agents_by(
            env.db, recorded.statements, "idx_agents_verified_did_aw"
        )


@pytest.mark.asyncio
async def test_a_persons_own_agents_are_read_by_the_person(
    shared_test_pool, monkeypatch
):
    """However large their teams are: the index condition is the person."""
    from aweb.own_agents import own_agents

    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        recorded = _Recorded(monkeypatch, "a.answers_to_did_aw = $1")
        recorded.recording = True
        await own_agents(
            env.db,
            person_did_aw="did:aw:z6MkPlanCheckPerson",
            computer="did:aw:z6MkPlanCheckComputer",
            after=uuid4(),
        )
        recorded.recording = False
        assert len(recorded.statements) == 1
        await _assert_reads_agents_by(
            env.db, recorded.statements, "idx_agents_answering_person_live"
        )

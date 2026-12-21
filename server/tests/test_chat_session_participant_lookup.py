"""The caller's sessions with one participant, by key (aweb-aegq.4.10.1).

GET /v1/chat/sessions?participant=<did:aw | did:key | address> answers only the
caller's own sessions that have that participant, keyset-paged like the list.
A did:key also matches a participant's current_did_key. An alias is refused:
it is no identity filter, and participants may share one (Protocol 1421b825).
The read reads the smaller side, so the rows read stay flat when the other side grows.
"""

import pytest

from aweb.messaging.chat import ensure_session
from aweb.messaging.chat_storage import store_chat
from messaging_actor_support import (
    admit_messaging_actor,
    messaging_actor_headers,
    register_messaging_team,
)
from test_chat_participant_state import ReadCost
from test_dashboard_privacy import TEAM, privacy_stack


def _actor_row(actor):
    return {
        "did": actor.did_key,
        "alias": actor.did_key[-12:],
        "agent_id": actor.agent_id,
    }


async def _chat(env, *rows):
    session_id = await ensure_session(
        env.infra, team_id=TEAM, participant_rows=list(rows), created_by=rows[0]["did"]
    )
    await store_chat(
        env.infra, session_id=session_id, sender_did=rows[0]["did"], body="hello"
    )
    return str(session_id)


def _stranger(name):
    # A participant row that needs no admitted agent: a remote identity.
    return {"did": f"did:key:z6Mk{name}", "alias": name}


async def _sessions(env, actor, query, *, status=200):
    response = await env.client.get(
        f"/v1/chat/sessions?{query}", headers=messaging_actor_headers(actor)
    )
    assert response.status_code == status, response.text
    return response.json()


@pytest.mark.asyncio
async def test_participant_filter_returns_only_the_callers_sessions_with_them(
    shared_test_pool, monkeypatch
):
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        viewer = await admit_messaging_actor(
            env, alias="lookup-viewer", team_id=TEAM, local=True
        )
        alice = await admit_messaging_actor(
            env, alias="lookup-alice", team_id=TEAM, local=True
        )
        bob = await admit_messaging_actor(
            env, alias="lookup-bob", team_id=TEAM, local=True
        )
        with_alice = await _chat(env, _actor_row(viewer), _actor_row(alice))
        with_bob = await _chat(env, _actor_row(viewer), _actor_row(bob))
        # Sessions the viewer is not in must never show, nor reveal they exist.
        await _chat(env, _actor_row(alice), _actor_row(bob))
        await _chat(env, _actor_row(alice), _stranger("Elsewhere"))

        found = await _sessions(env, viewer, f"participant={alice.did_key}")
        assert [item["session_id"] for item in found["sessions"]] == [with_alice]
        assert found["has_more"] is False and found["next_cursor"] is None
        assert alice.did_key in found["sessions"][0]["participant_dids"]
        # The viewer sent the only message: nothing of it is unread for them.
        assert found["sessions"][0]["unread_count"] == 0
        found = await _sessions(env, alice, f"participant={viewer.did_key}")
        assert [item["session_id"] for item in found["sessions"]] == [with_alice]
        assert found["sessions"][0]["unread_count"] == 1

        found = await _sessions(env, viewer, f"participant={bob.did_key}")
        assert [item["session_id"] for item in found["sessions"]] == [with_bob]

        # Alice asking about Bob sees her own session with him only.
        found = await _sessions(env, alice, f"participant={bob.did_key}")
        assert len(found["sessions"]) == 1
        assert viewer.did_key not in found["sessions"][0]["participant_dids"]

        nobody = await _sessions(env, viewer, "participant=did:key:z6MkNobodyAtAll")
        assert nobody["sessions"] == []


@pytest.mark.asyncio
async def test_participant_filter_matches_did_aw_current_did_key_and_address(
    shared_test_pool, monkeypatch
):
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        viewer = await admit_messaging_actor(
            env, alias="forms-viewer", team_id=TEAM, local=True
        )
        remote = {
            "did": "did:aw:FormsRemote",
            "current_did_key": "did:key:z6MkFormsRemoteKey",
            "address": "acme.example/Monitor",
            "alias": "monitor",
        }
        session_id = await _chat(env, _actor_row(viewer), remote)
        await _chat(env, _actor_row(viewer), _stranger("FormsOther"))

        for value in (
            "did:aw:FormsRemote",
            "did:key:z6MkFormsRemoteKey",
            "acme.example/Monitor",
            # Addresses compare without case, as the clients compare them.
            "ACME.example/monitor",
        ):
            found = await _sessions(env, viewer, f"participant={value}")
            assert [item["session_id"] for item in found["sessions"]] == [session_id], (
                value
            )


@pytest.mark.asyncio
async def test_participant_filter_refuses_an_alias_and_other_values(
    shared_test_pool, monkeypatch
):
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        viewer = await admit_messaging_actor(
            env, alias="refuse-viewer", team_id=TEAM, local=True
        )
        for value in ("monitor", "did:web:example.com", "a/b/c", "/monitor", "did:aw:"):
            refused = await _sessions(env, viewer, f"participant={value}", status=422)
            assert "participant" in str(refused["detail"]), value
            assert "alias" in str(refused["detail"]), value


@pytest.mark.asyncio
async def test_participant_filter_pages_with_the_list_cursor(
    shared_test_pool, monkeypatch
):
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        viewer = await admit_messaging_actor(
            env, alias="paged-viewer", team_id=TEAM, local=True
        )
        target = _stranger("PagedTarget")
        expected = []
        for index in range(5):
            # Group sessions: one pair is one session, so each gets a third party.
            expected.append(
                await _chat(env, _actor_row(viewer), target, _stranger(f"Paged{index}"))
            )
            await _chat(env, _actor_row(viewer), _stranger(f"Unrelated{index}"))
        seen, cursor = [], None
        while True:
            query = f"participant={target['did']}&limit=2" + (
                f"&cursor={cursor}" if cursor else ""
            )
            page = await _sessions(env, viewer, query)
            seen.extend(item["session_id"] for item in page["sessions"])
            if not page["has_more"]:
                break
            cursor = page["next_cursor"]
        assert seen == list(reversed(expected))


async def _measure_lookup(env, cost, viewer, participant):
    await env.db.execute(
        "VACUUM ANALYZE {{tables.chat_participant_state}}, "
        "{{tables.chat_participants}}, {{tables.chat_sessions}}"
    )
    found, rows = await cost.measure(
        lambda: _sessions(env, viewer, f"participant={participant}&limit=50")
    )
    return [item["session_id"] for item in found["sessions"]], rows


@pytest.mark.asyncio
async def test_lookup_cost_stays_flat_as_the_participants_other_sessions_grow(
    shared_test_pool, monkeypatch
):
    """A coordinator in thousands of sessions, of which the caller shares 3."""
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        cost = ReadCost(env, monkeypatch)
        measured = {}
        for others in (10, 10_000):
            viewer = await admit_messaging_actor(
                env, alias=f"coord{others}-viewer", team_id=TEAM, local=True
            )
            coordinator = _stranger(f"Coordinator{others}")
            shared = [
                await _chat(
                    env, _actor_row(viewer), coordinator, _stranger(f"C{others}x{n}")
                )
                for n in range(3)
            ]
            for n in range(others):
                await _chat(env, coordinator, _stranger(f"C{others}o{n}"))
            found, rows = await _measure_lookup(env, cost, viewer, coordinator["did"])
            assert sorted(found) == sorted(shared)
            measured[others] = rows
        print("LOOKUP COST, PARTICIPANT SIDE GROWS", measured)
        assert measured[10_000] <= measured[10] + 40, measured


@pytest.mark.asyncio
async def test_lookup_cost_stays_flat_as_the_callers_own_sessions_grow(
    shared_test_pool, monkeypatch
):
    """The caller is the coordinator; the participant shares 2 of its sessions.

    Past the cap the read counts the caller's sessions up to the cap, then
    starts from the participant's: a fixed cost that stops growing at the cap.
    """
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        cost = ReadCost(env, monkeypatch)
        measured = {}
        for own in (10, 300, 2_000):
            viewer = await admit_messaging_actor(
                env, alias=f"own{own}-viewer", team_id=TEAM, local=True
            )
            person = {
                "did": f"did:aw:Person{own}",
                "current_did_key": f"did:key:z6MkPerson{own}Key",
                "address": f"acme.example/person{own}",
                "alias": "person",
            }
            shared = [
                await _chat(env, _actor_row(viewer), person, _stranger(f"P{own}x{n}"))
                for n in range(2)
            ]
            for n in range(own):
                await _chat(env, _actor_row(viewer), _stranger(f"P{own}o{n}"))
            measured[own] = {}
            for value in (person["did"], person["current_did_key"], person["address"]):
                found, rows = await _measure_lookup(env, cost, viewer, value)
                assert sorted(found) == sorted(shared), value
                measured[own][
                    value.split(":")[1] if value.startswith("did:") else "address"
                ] = rows
        print("LOOKUP COST, CALLER SIDE GROWS", measured)
        for form, few in measured[300].items():
            assert measured[2_000][form] <= few + 40, (form, measured)
            # Below the cap the caller's own sessions are read, as the list reads them.
            assert measured[10][form] <= few, (form, measured)

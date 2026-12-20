"""A continued chat send reads its recipients' facts set-based (aweb-aegq.4.23).

The statements a send runs do not grow with the session's participants, and
every per-recipient decision is the one the per-recipient reads made: the
same refusal, with the same status and message, at the same recipient.
Members are admitted through registry writes and signed connect, sessions
through the product's ensure_session, and policy through its own routes.
"""

from __future__ import annotations

import json
from uuid import uuid4

import pytest
from pgdbm import AsyncDatabaseManager
from pgdbm.core import TransactionManager

from awid.identity_observation import IdentityKind
from awid.ratelimit import NoOpRateLimiter
from aweb.application_state import application_registry_client
from aweb.messaging.chat import ensure_session
from messaging_actor_support import (
    admit_messaging_actor,
    archive_messaging_actor,
    messaging_actor_headers,
    register_messaging_team,
    set_messaging_inbound_mode,
)
from test_dashboard_privacy import TEAM, privacy_stack

DOMAIN = TEAM.split(":", 1)[1]
_METHODS = (
    "execute",
    "execute_many",
    "executemany",
    "fetch_all",
    "fetch_one",
    "fetch_val",
    "fetch_value",
)


class _Statements:
    """Counts every statement the database managers and transactions run."""

    def __init__(self, monkeypatch):
        self.recording = False
        self.count = 0
        for cls in (AsyncDatabaseManager, TransactionManager):
            for name in _METHODS:
                if not hasattr(cls, name):
                    continue

                def wrap(original):
                    async def observed(manager, sql, *args, **kwargs):
                        if self.recording:
                            self.count += 1
                        return await original(manager, sql, *args, **kwargs)

                    return observed

                monkeypatch.setattr(cls, name, wrap(getattr(cls, name)))


async def _admit(env, alias, *, human=False):
    return await admit_messaging_actor(
        env,
        alias=alias,
        team_id=TEAM,
        address=f"{DOMAIN}/{alias}",
        kind=IdentityKind.HUMAN if human else IdentityKind.UNKNOWN,
    )


def _row(actor, alias):
    return {
        "did": actor.stable_id,
        "did_key": actor.did_key,
        "agent_id": actor.agent_id,
        "alias": alias,
        "address": actor.address,
    }


async def _session(env, sender, members):
    """members: (alias, actor) in the order they joined."""
    return await ensure_session(
        env.infra,
        team_id=TEAM,
        participant_rows=[_row(sender, sender.address.split("/", 1)[1])]
        + [_row(actor, alias) for alias, actor in members],
        created_by=sender.address.split("/", 1)[1],
    )


async def _send(env, sender, session_id):
    raw = json.dumps({"body": "hello"}).encode()
    return await env.client.post(
        f"/v1/chat/sessions/{session_id}/messages",
        content=raw,
        headers=messaging_actor_headers(sender, body=raw),
    )


async def _retire(env, actor):
    await archive_messaging_actor(
        env.db,
        env.redis,
        team_id=TEAM,
        agent_id=actor.agent_id,
        registry_client=application_registry_client(env.app.state),
    )


def _prefix():
    return "s" + uuid4().hex[:8]


@pytest.mark.asyncio
async def test_a_send_runs_the_same_statements_at_any_participant_count(
    shared_test_pool, monkeypatch
):
    # Two hundred admissions; registry rate limits are not under test here.
    async with privacy_stack(
        shared_test_pool,
        monkeypatch,
        aliases=(),
        registry_rate_limiter=NoOpRateLimiter(),
    ) as env:
        await register_messaging_team(env, team_id=TEAM)
        prefix = _prefix()
        sender = await _admit(env, f"{prefix}-sender")
        statements = _Statements(monkeypatch)
        counts = {}
        members = []
        for size in (2, 20, 200):
            while len(members) < size - 1:
                alias = f"{prefix}-p{len(members):03d}"
                members.append((alias, await _admit(env, alias)))
            session_id = await _session(env, sender, members)
            statements.count = 0
            statements.recording = True
            response = await _send(env, sender, session_id)
            statements.recording = False
            assert response.status_code == 200, response.text
            counts[size] = statements.count
        assert counts[2] == counts[20] == counts[200], counts


# Each group has one recipient that differs, between two that do not, so a
# set read that misattributed one recipient's rows to another would answer
# differently. The expected answers are the per-recipient reads' answers,
# recorded from the code before aweb-aegq.4.23.
def _person_refusal(names):
    return {
        "detail": f"{', '.join(names)} {'is a person' if len(names) == 1 else 'are people'}; aweb reaches people by mail: aw mail send --to {names[0]}",
        "reason": "recipient_human_mail_only",
        "retryable": False,
        "recipients": list(names),
    }


DELIVERED = (200, {"delivered": True})


def _answer(response):
    body = response.json()
    if response.status_code == 200:
        return 200, {"delivered": body["delivered"]}
    body.pop("correlation_id", None)
    return response.status_code, body


def _expected(case, bravo):
    return {
        "contacts-only inbound policy": (
            403,
            {
                "detail": "Recipient only accepts messages from exact active contacts. Ask the recipient to add your exact address as a contact or check their inbound policy.",
                "reason": "recipient_policy_rejected",
            },
        ),
        "live verified human": (422, _person_refusal([bravo])),
        # The lifecycle archive takes the member out of its chats, so the
        # rest of the group is still reached.
        "retired agent": DELIVERED,
        "retired human": DELIVERED,
    }[case]


REFUSALS = (
    "contacts-only inbound policy",
    "live verified human",
    "retired agent",
    "retired human",
)


@pytest.mark.asyncio
@pytest.mark.parametrize("case", REFUSALS)
async def test_one_differing_recipient_in_a_group_is_decided_as_before(
    shared_test_pool, monkeypatch, case
):
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        prefix = _prefix()
        sender = await _admit(env, f"{prefix}-sender")
        amber, bravo, cyan = (f"{prefix}-{name}" for name in ("amber", "bravo", "cyan"))
        differing = await _admit(env, bravo, human="human" in case)
        members = [
            (amber, await _admit(env, amber)),
            (bravo, differing),
            (cyan, await _admit(env, cyan)),
        ]
        session_id = await _session(env, sender, members)
        if case == "contacts-only inbound policy":
            await set_messaging_inbound_mode(env, differing, "contacts_only")
        if case.startswith("retired"):
            await _retire(env, differing)
        response = await _send(env, sender, session_id)
        assert _answer(response) == _expected(case, differing.address)


@pytest.mark.asyncio
async def test_every_verified_human_in_a_group_is_named_in_order(
    shared_test_pool, monkeypatch
):
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        prefix = _prefix()
        sender = await _admit(env, f"{prefix}-sender")
        amber, bravo, cyan = (f"{prefix}-{name}" for name in ("amber", "bravo", "cyan"))
        members = [
            (amber, await _admit(env, amber, human=True)),
            (bravo, await _admit(env, bravo)),
            (cyan, await _admit(env, cyan, human=True)),
        ]
        session_id = await _session(env, sender, members)
        response = await _send(env, sender, session_id)
        assert _answer(response) == (
            422,
            _person_refusal([members[0][1].address, members[2][1].address]),
        )


@pytest.mark.asyncio
async def test_a_group_with_no_failing_recipient_is_delivered(
    shared_test_pool, monkeypatch
):
    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        prefix = _prefix()
        sender = await _admit(env, f"{prefix}-sender")
        members = [
            (alias, await _admit(env, alias))
            for alias in (f"{prefix}-{name}" for name in ("amber", "bravo", "cyan"))
        ]
        session_id = await _session(env, sender, members)
        response = await _send(env, sender, session_id)
        assert response.status_code == 200, response.text
        assert response.json()["delivered"] is True


@pytest.mark.asyncio
async def test_the_agent_chat_check_reads_every_recipients_kind_at_once(
    shared_test_pool, monkeypatch
):
    """Without locked rows, the check reads each recipient's kind: a verified
    human by its stable DID and one by its key alone are both refused and
    named in order, in one statement."""
    from aweb.messaging.chat_policy import HumanChatRefused, require_agent_chat

    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        prefix = _prefix()
        amber, bravo, cyan = (f"{prefix}-{name}" for name in ("amber", "bravo", "cyan"))
        humans = (
            await _admit(env, amber, human=True),
            await _admit(env, cyan, human=True),
        )
        agent = await _admit(env, bravo)
        recipients = [
            {"did_aw": humans[0].stable_id, "alias": amber},
            {"did_aw": agent.stable_id, "alias": bravo},
            {"did_key": humans[1].did_key, "alias": cyan},
        ]
        statements = _Statements(monkeypatch)
        statements.recording = True
        with pytest.raises(HumanChatRefused) as refused:
            await require_agent_chat(env.infra, recipients)
        statements.recording = False
        assert refused.value.recipients == [amber, cyan]
        assert statements.count == 1


@pytest.mark.asyncio
async def test_the_liveness_set_read_decides_each_participant_as_its_single_read(
    shared_test_pool, monkeypatch
):
    """A person the lifecycle archived keeps a deleted row; a participant
    naming it is refused, at that participant, as the single read refused."""
    from aweb.messaging.mail_routing import (
        ParticipantRetiredError,
        _require_live_mail_participant,
        require_live_mail_participants,
    )

    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        prefix = _prefix()
        actors = [
            await _admit(env, f"{prefix}-amber"),
            await _admit(env, f"{prefix}-bravo", human=True),
            await _admit(env, f"{prefix}-cyan", human=True),
        ]
        await _retire(env, actors[1])
        participants = [
            {"did": actor.stable_id, "alias": actor.address, "agent_id": actor.agent_id}
            for actor in actors
        ]
        single = None
        for participant in participants:
            try:
                await _require_live_mail_participant(
                    env.infra, participant, {}, human_only=True
                )
            except ParticipantRetiredError as error:
                single = error.detail
                break
        statements = _Statements(monkeypatch)
        statements.recording = True
        with pytest.raises(ParticipantRetiredError) as refused:
            await require_live_mail_participants(
                env.infra, participants, {}, human_only=True
            )
        statements.recording = False
        assert single == refused.value.detail
        assert refused.value.detail["message"].startswith(f"{prefix}-bravo has moved")
        assert statements.count == 1


@pytest.mark.asyncio
async def test_an_unreadable_inbound_policy_is_refused_as_its_single_read(
    shared_test_pool, monkeypatch
):
    """An identity with no live member row has no readable policy: the set
    read stores the refusal and the recipient is refused, never opened."""
    from aweb.inbound_modes import effective_inbound_modes
    from aweb.messaging.delivery_policy import (
        DeliveryPolicyRefused,
        recipient_inbound_mode,
    )

    async def outcome(recipient, **modes):
        try:
            return str(await recipient_inbound_mode(env.infra, recipient, **modes))
        except DeliveryPolicyRefused as error:
            return (error.status_code, error.detail)

    async with privacy_stack(shared_test_pool, monkeypatch, aliases=()) as env:
        await register_messaging_team(env, team_id=TEAM)
        prefix = _prefix()
        amber = await _admit(env, f"{prefix}-amber")
        bravo = await _admit(env, f"{prefix}-bravo")
        await set_messaging_inbound_mode(env, bravo, "contacts_only")
        dids = [amber.stable_id, "did:aw:" + uuid4().hex, bravo.stable_id]
        statements = _Statements(monkeypatch)
        statements.recording = True
        modes = await effective_inbound_modes(env.db, dids, for_share=True)
        statements.recording = False
        assert statements.count == 1
        single = [await outcome({"policy_did_aw": did}) for did in dids]
        batched = [
            await outcome({"policy_did_aw": did}, inbound_modes=modes) for did in dids
        ]
        assert batched == single
        assert single[1] == (
            403,
            "Recipient inbound policy is unavailable. Ask the recipient to reconnect or the server operator to check the recipient's policy.",
        )

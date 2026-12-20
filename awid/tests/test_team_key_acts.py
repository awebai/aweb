"""The namespace controller's team-key act is kept and served as evidence.

Rotation goes through the real AWID route in both signed forms; the served
record is checked by the SDK verifier a relying server uses, with no registry
trust beyond the bytes it returns.
"""

from __future__ import annotations

import base64
import logging
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from awid.external_authority import DNSLookup
from awid.registry import RegistryClient
from awid.signing import canonical_json_bytes, sign_message
from awid.team_key_acts import (
    MemoryTeamKeyPins,
    TeamKeyActError,
    TeamKeyMemo,
    TeamKeyPin,
    TeamKeyUnverified,
    pinned_team_key,
    verify_team_key_act,
    verify_team_key_change,
)
from test_controller_request_v2_http import ORIGIN, keypair, send  # noqa: F401

ROTATE_PATH = "/v1/namespaces/local/teams/base/rotate"
ACT_PATH = "/v1/namespaces/local/teams/base/key-act"


@pytest.mark.asyncio
async def test_new_private_team_has_an_anonymous_controller_key_act(controller_app):
    env = controller_app
    _, team_key = keypair()
    body = {"name": "initial", "team_did_key": team_key, "visibility": "private"}
    response = await send(
        env,
        "POST",
        "/v1/namespaces/local/teams",
        {
            "domain": "local",
            "operation": "create_team",
            "name": "initial",
            "team_did_key": team_key,
        },
        body,
    )
    assert response.status_code == 200, response.text
    assert (
        await env.client.get("/v1/namespaces/local/teams/initial")
    ).status_code == 403
    response = await env.client.get("/v1/namespaces/local/teams/initial/key-act")
    assert response.status_code == 200, response.text
    record = response.json()
    assert record["team_did_key"] == team_key
    assert (
        verify_team_key_act(
            record, domain="local", name="initial", team_did_key=team_key
        ).signer_did_key
        == env.controller[1]
    )
    _, substituted_key = keypair()
    record["team_did_key"] = substituted_key
    with pytest.raises(TeamKeyActError) as refused:
        verify_team_key_act(
            record, domain="local", name="initial", team_did_key=substituted_key
        )
    assert refused.value.reason == "key_mismatch"


@pytest.mark.asyncio
@pytest.mark.parametrize("covering", [False, True])
async def test_create_requires_the_key_in_its_controller_claims(
    controller_app, covering
):
    env = controller_app
    _, team_key = keypair()
    act_count = await env.db.fetch_value(
        "SELECT count(*) FROM {{tables.team_key_acts}}"
    )
    response = await send(
        env,
        "POST",
        "/v1/namespaces/local/teams",
        {"domain": "local", "operation": "create_team", "name": "unbound"},
        {"name": "unbound", "team_did_key": team_key},
        covering=covering,
    )
    assert response.status_code == 401, response.text
    assert (
        await env.db.fetch_value(
            "SELECT count(*) FROM {{tables.teams}} WHERE domain='local' AND name='unbound'"
        )
        == 0
    )
    assert (
        await env.db.fetch_value("SELECT count(*) FROM {{tables.team_key_acts}}")
        == act_count
    )


@pytest.mark.asyncio
async def test_stale_expected_team_key_refuses_without_writing(controller_app):
    env = controller_app
    stale_key = env.team[1]
    await _rotate(env, keypair()[1])
    _, new_key = keypair()
    before = await env.db.fetch_one(
        "SELECT team_did_key, key_tenure FROM {{tables.teams}} WHERE domain='local' AND name='base'"
    )
    act_count = await env.db.fetch_value(
        "SELECT count(*) FROM {{tables.team_key_acts}}"
    )
    payload = {"expected_team_did_key": stale_key, "new_team_did_key": new_key}
    response = await send(
        env,
        "POST",
        ROTATE_PATH,
        {"domain": "local", "operation": "rotate_team_key", "name": "base", **payload},
        payload,
    )
    assert response.status_code == 409, response.text
    assert response.json()["detail"]["code"] == "team_key_not_current"
    assert (
        await env.db.fetch_one(
            "SELECT team_did_key, key_tenure FROM {{tables.teams}} WHERE domain='local' AND name='base'"
        )
        == before
    )
    assert (
        await env.db.fetch_value("SELECT count(*) FROM {{tables.team_key_acts}}")
        == act_count
    )


async def _rotate(env, new_did_key, *, covering=True):
    expected_key = await env.db.fetch_value(
        "SELECT team_did_key FROM {{tables.teams}} WHERE domain='local' AND name='base'"
    )
    keys = {"expected_team_did_key": expected_key, "new_team_did_key": new_did_key}
    response = await send(
        env,
        "POST",
        ROTATE_PATH,
        {
            "domain": "local",
            "operation": "rotate_team_key",
            "name": "base",
            **keys,
        },
        keys,
        covering=covering,
    )
    assert response.status_code == 200, response.text


def _legacy_act(signer, claims, timestamp=None):
    key, did = signer
    payload = canonical_json_bytes(
        {**claims, "timestamp": timestamp or datetime.now(timezone.utc).isoformat()}
    )
    return {
        "signer_did_key": did,
        "signed_payload": base64.urlsafe_b64encode(payload).rstrip(b"=").decode(),
        "signature": sign_message(key, payload),
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("covering", [True, False])
async def test_rotation_keeps_a_verifiable_controller_act(controller_app, covering):
    env = controller_app
    _, new_did_key = keypair()
    before = datetime.now(timezone.utc) - timedelta(seconds=1)
    await _rotate(env, new_did_key, covering=covering)

    response = await env.client.get(ACT_PATH)

    assert response.status_code == 200, response.text
    record = response.json()
    assert record["team_id"] == "base:local"
    assert record["team_did_key"] == new_did_key
    act = verify_team_key_act(
        record, domain="local", name="base", team_did_key=new_did_key
    )
    assert act.signer_did_key == env.controller[1]
    assert before <= act.signed_at <= datetime.now(timezone.utc)


@pytest.mark.asyncio
async def test_the_served_act_is_the_one_that_set_the_current_key(controller_app):
    env = controller_app
    _, first = keypair()
    _, second = keypair()
    await _rotate(env, first)
    first_act = (await env.client.get(ACT_PATH)).json()
    await _rotate(env, second)

    record = (await env.client.get(ACT_PATH)).json()

    assert verify_team_key_act(record, domain="local", name="base", team_did_key=second)
    # An older act cannot stand in for the current key.
    with pytest.raises(TeamKeyActError) as refused:
        verify_team_key_act(first_act, domain="local", name="base", team_did_key=second)
    assert refused.value.reason == "key_mismatch"


@pytest.mark.asyncio
async def test_rotation_to_the_same_key_records_a_fresh_act(controller_app):
    env = controller_app
    _, new_did_key = keypair()
    await _rotate(env, new_did_key)
    first = verify_team_key_act(
        (await env.client.get(ACT_PATH)).json(),
        domain="local",
        name="base",
        team_did_key=new_did_key,
    )
    await _rotate(env, new_did_key)

    again = verify_team_key_act(
        (await env.client.get(ACT_PATH)).json(),
        domain="local",
        name="base",
        team_did_key=new_did_key,
    )

    assert again.signed_at > first.signed_at


@pytest.mark.asyncio
async def test_a_private_team_act_is_read_anonymously(controller_app):
    env = controller_app
    _, new_did_key = keypair()
    await _rotate(env, new_did_key)
    await env.db.execute(
        "UPDATE {{tables.teams}} SET visibility='private' WHERE domain='local' AND name='base'"
    )

    team = await env.client.get("/v1/namespaces/local/teams/base")
    act = await env.client.get(ACT_PATH)

    assert team.status_code != 200
    assert act.status_code == 200, act.text
    assert verify_team_key_act(
        act.json(), domain="local", name="base", team_did_key=new_did_key
    )


def _claims(**overrides):
    return {
        "domain": "local",
        "operation": "rotate_team_key",
        "name": "base",
        "new_team_did_key": "K",
        **overrides,
    }


def test_verifier_accepts_the_exact_act():
    signer = keypair()
    _, team = keypair()
    act = verify_team_key_act(
        _legacy_act(signer, _claims(new_team_did_key=team)),
        domain="local",
        name="base",
        team_did_key=team,
    )
    assert act.signer_did_key == signer[1]


@pytest.mark.parametrize(
    ("claims", "reason"),
    [
        ({"operation": "delete_team"}, "wrong_operation"),
        ({"domain": "other.test"}, "team_mismatch"),
        ({"name": "other"}, "team_mismatch"),
    ],
)
def test_verifier_refuses_an_act_for_another_operation_or_team(claims, reason):
    signer = keypair()
    _, team = keypair()
    record = _legacy_act(signer, _claims(new_team_did_key=team, **claims))
    with pytest.raises(TeamKeyActError) as refused:
        verify_team_key_act(record, domain="local", name="base", team_did_key=team)
    assert refused.value.reason == reason


def test_verifier_refuses_a_signature_by_another_key():
    _, team = keypair()
    record = _legacy_act(keypair(), _claims(new_team_did_key=team))
    record["signer_did_key"] = keypair()[1]
    with pytest.raises(TeamKeyActError) as refused:
        verify_team_key_act(record, domain="local", name="base", team_did_key=team)
    assert refused.value.reason == "bad_signature"


@pytest.mark.parametrize("timestamp", ["2026-11-12T10:00:00", "not-a-time"])
def test_verifier_refuses_an_act_without_a_zoned_timestamp(timestamp):
    _, team = keypair()
    record = _legacy_act(keypair(), _claims(new_team_did_key=team), timestamp=timestamp)
    with pytest.raises(TeamKeyActError) as refused:
        verify_team_key_act(record, domain="local", name="base", team_did_key=team)
    assert refused.value.reason == "malformed"


@pytest.mark.parametrize(
    "record",
    [{}, {"signer_did_key": "x", "signed_payload": "!!", "signature": "y"}, None],
)
def test_verifier_refuses_a_malformed_record(record):
    with pytest.raises(TeamKeyActError) as refused:
        verify_team_key_act(record, domain="local", name="base", team_did_key="K")
    assert refused.value.reason == "malformed"


class TXTAnswers:
    """The DNS answers a relying server would see, by query name."""

    def __init__(self, answers: dict[str, DNSLookup]) -> None:
        self._answers = answers

    async def lookup_txt(self, name: str) -> DNSLookup:
        return self._answers.get(name, DNSLookup("nxdomain"))


def _dns(name: str, controller: str) -> TXTAnswers:
    return TXTAnswers(
        {name: DNSLookup("record", (f"awid=v1; controller={controller};",))}
    )


def _example_act(signer, team, timestamp=None):
    return _legacy_act(
        signer,
        _claims(domain="team.example.com", new_team_did_key=team),
        timestamp=timestamp,
    )


async def _change(record, team, *, resolver, pinned_at=None):
    return await verify_team_key_change(
        record,
        domain="team.example.com",
        name="base",
        team_did_key=team,
        pinned_at=pinned_at,
        resolver=resolver,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("dns_name", ["_awid.team.example.com", "_awid.example.com"])
async def test_change_is_accepted_from_the_controller_dns_names(dns_name):
    signer = keypair()
    _, team = keypair()
    act = await _change(
        _example_act(signer, team), team, resolver=_dns(dns_name, signer[1])
    )
    assert act.signer_did_key == signer[1]


@pytest.mark.asyncio
async def test_change_signed_by_a_controller_dns_does_not_name_is_refused():
    registry_controller = keypair()
    _, team = keypair()
    with pytest.raises(TeamKeyActError) as refused:
        await _change(
            _example_act(registry_controller, team),
            team,
            resolver=_dns("_awid.team.example.com", keypair()[1]),
        )
    assert refused.value.reason == "signer_not_controller"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "lookup", [DNSLookup("nxdomain"), DNSLookup("servfail"), DNSLookup("timeout")]
)
async def test_change_without_a_dns_controller_is_refused(lookup):
    signer = keypair()
    _, team = keypair()
    resolver = TXTAnswers(
        {"_awid.team.example.com": lookup, "_awid.example.com": lookup}
    )
    with pytest.raises(TeamKeyActError) as refused:
        await _change(_example_act(signer, team), team, resolver=resolver)
    assert refused.value.reason == "controller_unavailable"


@pytest.mark.asyncio
async def test_change_must_be_newer_than_the_act_behind_the_pin():
    signer = keypair()
    _, team = keypair()
    signed_at = datetime(2026, 11, 12, 10, 0, tzinfo=timezone.utc)
    record = _example_act(signer, team, timestamp=signed_at.isoformat())
    resolver = _dns("_awid.team.example.com", signer[1])
    for pinned_at in (signed_at, signed_at + timedelta(seconds=1)):
        with pytest.raises(TeamKeyActError) as refused:
            await _change(record, team, resolver=resolver, pinned_at=pinned_at)
        assert refused.value.reason == "not_newer"
    act = await _change(
        record, team, resolver=resolver, pinned_at=signed_at - timedelta(seconds=1)
    )
    assert act.signed_at == signed_at


@pytest.mark.asyncio
async def test_registry_client_reads_the_served_act(controller_app):
    env = controller_app
    _, new_did_key = keypair()
    await _rotate(env, new_did_key)
    client = RegistryClient(
        registry_url=ORIGIN, transport=httpx.ASGITransport(app=env.app)
    )
    try:
        record = await client.get_team_key_act("local", "base")
        verify_team_key_act(
            record, domain="local", name="base", team_did_key=new_did_key
        )
        await env.db.execute("DELETE FROM {{tables.team_key_acts}}")
        unknown = await env.client.get("/v1/namespaces/local/teams/nobody/key-act")
        without_act = await env.client.get(ACT_PATH)
        assert (
            (unknown.status_code, unknown.json())
            == (without_act.status_code, without_act.json())
            == (404, {"detail": "Team key act not found"})
        )
        assert await client.get_team_key_act("local", "base") is None
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_a_typed_client_rotation_keeps_a_verifiable_act(controller_app):
    env = controller_app
    _, new_did_key = keypair()
    client = RegistryClient(
        registry_url=ORIGIN, transport=httpx.ASGITransport(app=env.app)
    )
    try:
        rotated = await client.rotate_team_key(
            "local",
            "base",
            expected_team_did_key=env.team[1],
            new_team_did_key=new_did_key,
            namespace_controller_signing_key=env.controller[0],
        )
        assert rotated["key_changed"] is True
        record = await client.get_team_key_act("local", "base")
        verify_team_key_act(
            record, domain="local", name="base", team_did_key=new_did_key
        )
        with pytest.raises(TeamKeyActError):
            verify_team_key_act(
                record, domain="local", name="base", team_did_key=env.team[1]
            )
    finally:
        await client.aclose()


TEAM_ID = "base:team.example.com"


def _fetch(record):
    async def fetch():
        return record

    return fetch


@pytest.mark.asyncio
async def test_a_team_never_seen_is_pinned_to_the_first_key():
    pins = MemoryTeamKeyPins()
    _, team = keypair()
    resolver = TXTAnswers({})
    assert (
        await pinned_team_key(
            TEAM_ID,
            team,
            pins=pins,
            fetch_act=_fetch(None),
            resolver=resolver,
            enforce=True,
        )
        == team
    )
    pin = await pins.pin(TEAM_ID)
    assert pin is not None
    assert pin.team_did_key == team
    assert pin.act_at is None
    assert pin.admitted_at is not None


@pytest.mark.asyncio
async def test_a_different_key_without_any_act_is_refused():
    pins = MemoryTeamKeyPins()
    _, pinned = keypair()
    _, served = keypair()
    initial_pin = await pins.first_sight(TEAM_ID, pinned)
    with pytest.raises(TeamKeyUnverified) as refused:
        await pinned_team_key(
            TEAM_ID,
            served,
            pins=pins,
            fetch_act=_fetch(None),
            resolver=TXTAnswers({}),
            enforce=True,
        )
    assert refused.value.reason == "no_act"
    assert await pins.pin(TEAM_ID) == TeamKeyPin(
        pinned, None, admitted_at=initial_pin.admitted_at
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("enforce", [True, False])
async def test_a_served_key_the_registry_act_does_not_name_keeps_the_pin(
    enforce, caplog
):
    """The registry serves K1 while its latest act names the pinned K0: a
    substituted key beside a genuine old act. The pin stays and K0 is used."""
    pins = MemoryTeamKeyPins()
    controller = keypair()
    _, pinned = keypair()
    _, served = keypair()
    initial_pin = await pins.first_sight(TEAM_ID, pinned)
    with caplog.at_level(logging.WARNING, logger="awid.team_key_acts"):
        key = await pinned_team_key(
            TEAM_ID,
            served,
            pins=pins,
            fetch_act=_fetch(_example_act(controller, pinned)),
            resolver=_dns("_awid.team.example.com", controller[1]),
            enforce=enforce,
        )
    assert key == pinned
    assert await pins.pin(TEAM_ID) == TeamKeyPin(
        pinned, None, admitted_at=initial_pin.admitted_at
    )
    assert [r.getMessage() for r in caplog.records] == [
        f"team_key_pin_kept team={TEAM_ID} pinned={pinned} served={served} reason=key_mismatch",
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("enforce", [True, False])
async def test_a_process_still_served_the_old_key_uses_the_rotated_pin(enforce):
    """After a rotation with an act, a process whose registry read predates it
    is served the old key; the act names the new one, so the pin stays."""
    pins = MemoryTeamKeyPins()
    controller = keypair()
    _, old = keypair()
    _, new = keypair()
    resolver = _dns("_awid.team.example.com", controller[1])
    await pins.first_sight(TEAM_ID, old)
    record = _example_act(controller, new)
    assert (
        await pinned_team_key(
            TEAM_ID,
            new,
            pins=pins,
            fetch_act=_fetch(record),
            resolver=resolver,
            enforce=enforce,
        )
        == new
    )
    moved = await pins.pin(TEAM_ID)
    assert moved is not None

    assert (
        await pinned_team_key(
            TEAM_ID,
            old,
            pins=pins,
            fetch_act=_fetch(record),
            resolver=resolver,
            enforce=enforce,
        )
        == new
    )
    assert await pins.pin(TEAM_ID) == moved


@pytest.mark.asyncio
@pytest.mark.parametrize("enforce", [True, False])
async def test_two_rotations_never_move_the_pin_to_the_middle_key(enforce):
    """K0 -> K1 -> K2 with an act each; a process still holding K1 sees the
    latest act (K2). The pin does not move to K1 and converges on K2."""
    pins = MemoryTeamKeyPins()
    controller = keypair()
    _, first = keypair()
    _, middle = keypair()
    _, last = keypair()
    resolver = _dns("_awid.team.example.com", controller[1])
    await pins.first_sight(TEAM_ID, first)
    latest = _example_act(controller, last)

    assert (
        await pinned_team_key(
            TEAM_ID,
            middle,
            pins=pins,
            fetch_act=_fetch(latest),
            resolver=resolver,
            enforce=enforce,
        )
        == first
    )
    recorded_pin = await pins.pin(TEAM_ID)
    assert recorded_pin is not None
    assert recorded_pin.team_did_key == first

    assert (
        await pinned_team_key(
            TEAM_ID,
            last,
            pins=pins,
            fetch_act=_fetch(latest),
            resolver=resolver,
            enforce=enforce,
        )
        == last
    )
    recorded_pin = await pins.pin(TEAM_ID)
    assert recorded_pin is not None
    assert recorded_pin.team_did_key == last
    assert (
        await pinned_team_key(
            TEAM_ID,
            middle,
            pins=pins,
            fetch_act=_fetch(latest),
            resolver=resolver,
            enforce=enforce,
        )
        == last
    )
    recorded_pin = await pins.pin(TEAM_ID)
    assert recorded_pin is not None
    assert recorded_pin.team_did_key == last


@pytest.mark.asyncio
async def test_without_enforcement_an_act_for_the_served_key_from_no_dns_controller_moves_the_pin():
    """The act names the served key but no controller DNS record names its
    signer (a hosted namespace, S-R1): measuring mode still moves the pin."""
    pins = MemoryTeamKeyPins()
    controller = keypair()
    _, pinned = keypair()
    _, served = keypair()
    initial_pin = await pins.first_sight(TEAM_ID, pinned)
    key = await pinned_team_key(
        TEAM_ID,
        served,
        pins=pins,
        fetch_act=_fetch(_example_act(controller, served)),
        resolver=TXTAnswers({}),
        enforce=False,
    )
    assert key == served
    assert await pins.pin(TEAM_ID) == TeamKeyPin(
        served, None, admitted_at=initial_pin.admitted_at
    )


@pytest.mark.asyncio
async def test_a_valid_act_moves_the_pin():
    pins = MemoryTeamKeyPins()
    controller = keypair()
    _, pinned = keypair()
    _, served = keypair()
    await pins.first_sight(TEAM_ID, pinned)
    record = _example_act(controller, served)
    key = await pinned_team_key(
        TEAM_ID,
        served,
        pins=pins,
        fetch_act=_fetch(record),
        resolver=_dns("_awid.team.example.com", controller[1]),
        enforce=True,
    )
    assert key == served
    moved = await pins.pin(TEAM_ID)
    assert moved is not None
    assert moved.team_did_key == served
    assert (
        moved.act_at
        == verify_team_key_act(
            record, domain="team.example.com", name="base", team_did_key=served
        ).signed_at
    )


@pytest.mark.asyncio
async def test_a_pin_that_moved_elsewhere_meanwhile_is_not_overwritten():
    controller = keypair()
    _, pinned = keypair()
    _, served = keypair()
    _, elsewhere = keypair()

    class Racing(MemoryTeamKeyPins):
        async def move(self, team_id, *, expected, new):
            self._pins[team_id] = TeamKeyPin(elsewhere, None)
            return False

    pins = Racing()
    await pins.first_sight(TEAM_ID, pinned)
    with pytest.raises(TeamKeyUnverified) as refused:
        await pinned_team_key(
            TEAM_ID,
            served,
            pins=pins,
            fetch_act=_fetch(_example_act(controller, served)),
            resolver=_dns("_awid.team.example.com", controller[1]),
            enforce=True,
        )
    assert refused.value.reason == "pin_moved"
    recorded_pin = await pins.pin(TEAM_ID)
    assert recorded_pin is not None
    assert recorded_pin.team_did_key == elsewhere


@pytest.mark.asyncio
async def test_without_enforcement_a_mismatch_is_logged_served_and_moves_the_pin(
    caplog,
):
    pins = MemoryTeamKeyPins()
    _, pinned = keypair()
    _, served = keypair()
    initial_pin = await pins.first_sight(TEAM_ID, pinned)
    with caplog.at_level(logging.WARNING, logger="awid.team_key_acts"):
        key = await pinned_team_key(
            TEAM_ID,
            served,
            pins=pins,
            fetch_act=_fetch(None),
            resolver=TXTAnswers({}),
            enforce=False,
        )
    assert key == served
    # The served key is the team's one current key on this server.
    assert await pins.pin(TEAM_ID) == TeamKeyPin(
        served, None, admitted_at=initial_pin.admitted_at
    )
    assert [r.getMessage() for r in caplog.records] == [
        f"team_key_pin_mismatch team={TEAM_ID} pinned={pinned} served={served} reason=no_act enforced=false",
        f"team_key_pin_moved_without_act team={TEAM_ID} from={pinned} to={served} reason=no_act",
    ]


@pytest.mark.asyncio
async def test_a_move_without_an_act_keeps_the_time_of_the_last_accepted_act():
    pins = MemoryTeamKeyPins()
    _, first = keypair()
    _, acted = keypair()
    _, served = keypair()
    initial_pin = await pins.first_sight(TEAM_ID, first)
    signed_at = datetime.now(timezone.utc)
    assert await pins.move(
        TEAM_ID,
        expected=TeamKeyPin(first, None, admitted_at=initial_pin.admitted_at),
        new=TeamKeyPin(acted, signed_at, admitted_at=initial_pin.admitted_at),
    )

    await pinned_team_key(
        TEAM_ID,
        served,
        pins=pins,
        fetch_act=_fetch(None),
        resolver=TXTAnswers({}),
        enforce=False,
    )

    assert await pins.pin(TEAM_ID) == TeamKeyPin(
        served, signed_at, admitted_at=initial_pin.admitted_at
    )


@pytest.mark.asyncio
async def test_with_enforcement_the_refusal_logs_the_same_line(caplog):
    pins = MemoryTeamKeyPins()
    _, pinned = keypair()
    _, served = keypair()
    await pins.first_sight(TEAM_ID, pinned)
    with (
        caplog.at_level(logging.WARNING, logger="awid.team_key_acts"),
        pytest.raises(TeamKeyUnverified),
    ):
        await pinned_team_key(
            TEAM_ID,
            served,
            pins=pins,
            fetch_act=_fetch(None),
            resolver=TXTAnswers({}),
            enforce=True,
        )
    assert [r.getMessage() for r in caplog.records] == [
        f"team_key_pin_mismatch team={TEAM_ID} pinned={pinned} served={served} reason=no_act enforced=true",
    ]


def test_the_memo_answers_only_the_served_key_it_saw_within_its_window():
    now = [100.0]
    memo = TeamKeyMemo(seconds=60, clock=lambda: now[0])
    _, served = keypair()
    _, other = keypair()
    _, answer = keypair()
    assert memo.get(TEAM_ID, served) is None
    memo.put(TEAM_ID, served, answer)
    assert memo.get(TEAM_ID, served) == answer
    assert memo.get(TEAM_ID, other) is None
    assert memo.get("other:team.example.com", served) is None
    now[0] += 59.9
    assert memo.get(TEAM_ID, served) == answer
    now[0] += 0.1
    assert memo.get(TEAM_ID, served) is None

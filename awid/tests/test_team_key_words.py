"""Since when a team does not trust a member's key, at the registry.

docs/awid-sot.md, "Not trusted since". The rule itself is tested in
test_key_times.py; here are the requests that say the words.
"""

from datetime import datetime, timedelta, timezone

import pytest
from awid.did import stable_id_from_did_key
from awid.pagination import encode_cursor
from test_controller_request_v2_http import certificate_body, keypair, send
from test_team_certificate_replaces import _list, _register, _registered
from test_team_server_rotation import BASE

pytestmark = pytest.mark.asyncio
NEVER = "1970-01-01T00:00:00Z"


def _at(**ago):
    moment = datetime.now(timezone.utc) - timedelta(**ago)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _iso(wire):
    return datetime.fromisoformat(wire.replace("Z", "+00:00")).isoformat()


async def _revoke(env, certificate_id, **said):
    claims = {
        "domain": "local",
        "operation": "revoke_certificate",
        "team_name": "base",
        "certificate_id": certificate_id,
    }
    return await send(
        env,
        "POST",
        f"{BASE}/certificates/revoke",
        claims,
        {"certificate_id": certificate_id, **said},
        signer=env.team,
    )


async def _times(env, certificate_id, **said):
    response = await _revoke(env, certificate_id, **said)
    assert response.status_code == 200, response.text
    return {key["did_key"]: key["not_trusted_since"] for key in response.json()["keys"]}


async def _rows(env):
    return await env.db.fetch_all(
        "SELECT * FROM {{tables.team_key_words}} ORDER BY position, ordinal"
    )


async def _refused(env, certificate_id, code, **said):
    before = await _rows(env)
    response = await _revoke(env, certificate_id, **said)
    assert response.status_code == 409, response.text
    assert response.json()["detail"]["code"] == code
    assert await _rows(env) == before
    return response.json()["detail"]


async def test_an_ordinary_end_says_no_word(controller_app):
    env = controller_app
    first = await _registered(env, certificate_body(env, alias="m"))
    assert await _times(env, first) == {}
    assert await _rows(env) == []
    again = await _revoke(env, first)
    assert again.status_code == 409
    assert again.json()["detail"] == "Certificate already revoked"


async def test_the_time_is_said_with_the_end_or_later_and_corrected(controller_app):
    """Cases 2 and 22."""
    env = controller_app
    member = keypair()
    key = member[1]
    first = await _registered(env, certificate_body(env, alias="m", member=member))
    late, early = _at(hours=1), _at(hours=5)
    assert await _times(env, first, effective_from=late) == {key: _iso(late)}
    assert await _times(env, first, effective_from=early) == {key: _iso(early)}
    written = await _rows(env)
    assert [row["kind"] for row in written] == [
        "named",
        "effective_from",
        "effective_from",
    ]
    # The one that counts already writes nothing; a later one is refused.
    assert await _times(env, first, effective_from=early) == {key: _iso(early)}
    assert await _rows(env) == written
    refused = await _refused(env, first, "invalid_cutoff", effective_from=late)
    assert refused["not_trusted_since"] == _iso(early)
    await _refused(env, first, "invalid_cutoff", effective_from=_at(hours=-1))

    # "Never" where a time was meant: corrected, and nobody is let in.
    assert await _times(env, first, effective_from=NEVER) == {key: _iso(NEVER)}
    word = {"did_key": key, "since": late}
    assert await _times(env, first, trust_again=[word]) == {key: _iso(late)}
    word = {"did_key": key, "since": None}
    assert await _times(env, first, trust_again=[word]) == {key: None}
    assert await _times(env, first, effective_from=early) == {key: _iso(early)}
    assert not await env.db.fetch_value(
        "SELECT count(*) FROM {{tables.team_certificates}} WHERE revoked_at IS NULL"
    )


async def test_trust_again_names_the_members_own_keys(controller_app):
    env = controller_app
    member, other = keypair(), keypair()
    first = await _registered(env, certificate_body(env, alias="m", member=member))
    others = await _registered(env, certificate_body(env, alias="o", member=other))
    own = {"did_key": member[1], "since": None}
    await _refused(env, first, "certificate_not_revoked", trust_again=[own])
    assert await env.db.fetch_value(
        "SELECT revoked_at IS NULL FROM {{tables.team_certificates}}"
        " WHERE certificate_id = $1",
        first,
    )
    # It is kept for a key without a time, which a server may still hold one for.
    assert await _times(env, first) == {}
    assert await _times(env, first, trust_again=[own]) == {member[1]: None}
    foreign = {"did_key": other[1], "since": None}
    await _refused(env, first, "not_this_members_key", trust_again=[own, foreign])
    assert await _times(env, others, effective_from=NEVER) == {other[1]: _iso(NEVER)}

    # The key that a new one replaced is that member's too.
    new = keypair()
    second = await _registered(env, certificate_body(env, alias="r", member=new))
    third = await _registered(
        env, certificate_body(env, alias="r", member=keypair()), replaces=second
    )
    await _times(env, third)
    replaced = {"did_key": new[1], "since": NEVER}
    assert (await _times(env, third, trust_again=[replaced]))[new[1]] == _iso(NEVER)


async def test_a_permanent_ids_keys_follow_one_another(controller_app):
    env = controller_app
    member = keypair()
    did_aw = stable_id_from_did_key(member[1])
    first = await _registered(
        env, certificate_body(env, alias="m", member=member, did_aw=did_aw)
    )
    thief = keypair()[1]
    await _log(env, did_aw, member[1], thief)
    since = _at(hours=2)
    expected = {member[1]: _iso(since), thief: _iso(since)}
    assert await _times(env, first, effective_from=since) == expected


async def _status(env, certificate_id):
    response = await env.client.get(f"{BASE}/certificates/{certificate_id}/status")
    assert response.status_code == 200, response.text
    return response.json()


async def _registration_refused(env, code, body, **said):
    async def state():
        certificates = await env.db.fetch_all(
            "SELECT * FROM {{tables.team_certificates}} ORDER BY id"
        )
        return certificates, await _rows(env)

    before = await state()
    response = await _register(env, body, **said)
    assert response.status_code == 409, response.text
    assert response.json()["detail"]["code"] == code
    assert await state() == before


async def test_a_key_with_a_time_is_named_only_with_a_word_for_it(controller_app):
    env = controller_app
    member = keypair()
    key, since = member[1], _at(hours=2)
    first = await _registered(env, certificate_body(env, alias="m", member=member))
    await _times(env, first, effective_from=since)
    back = certificate_body(env, alias="m", member=member)
    await _registration_refused(env, "member_not_trusted", back)
    # Another key's word is not enough, nor one that is not this member's.
    foreign = {"did_key": keypair()[1], "since": None}
    await _registration_refused(
        env, "not_this_members_key", back, trust_again=[foreign]
    )
    future = {"did_key": key, "since": _at(hours=-1)}
    await _registration_refused(env, "invalid_cutoff", back, trust_again=[future])

    assert (await _status(env, first))["not_trusted_since"] == _iso(since)
    again = {"did_key": key, "since": None}
    second = await _registered(env, back, trust_again=[again])
    for certificate in (first, second):
        status = await _status(env, certificate)
        assert (status["not_trusted_since"], status["said_at"]) == (None, None)
    # The team trusts the key up to a time: it stands, and the time counts.
    late = _at(hours=1)
    upto = {"did_key": key, "since": late}
    third = await _registered(
        env,
        certificate_body(env, alias="n", member=member),
        replaces=second,
        trust_again=[upto],
    )
    status = await _status(env, third)
    assert (status["status"], status["not_trusted_since"]) == ("active", _iso(late))
    assert status["said_at"]


async def test_a_replaced_key_gets_its_time_in_the_same_act(controller_app):
    """Without a permanent ID the new key is in no log with the old one, and
    needs no word."""
    env = controller_app
    old, new, since = keypair(), keypair(), _at(hours=2)
    first = await _registered(env, certificate_body(env, alias="m", member=old))
    body = certificate_body(env, alias="m", member=new)
    alone = await _register(env, body, effective_from=since)
    assert alone.status_code == 422, alone.text
    await _registration_refused(
        env, "invalid_cutoff", body, replaces=first, effective_from=_at(hours=-1)
    )
    second = await _registered(env, body, replaces=first, effective_from=since)
    replaced, standing = await _status(env, first), await _status(env, second)
    assert (replaced["status"], replaced["not_trusted_since"]) == (
        "revoked",
        _iso(since),
    )
    assert (standing["status"], standing["not_trusted_since"]) == ("active", None)
    assert [(row["kind"], row["did_key"]) for row in await _rows(env)] == [
        ("named", old[1]),
        ("effective_from", old[1]),
        ("named", new[1]),
    ]


async def _log(env, did_aw, *keys):
    # unreachable-state: changes of an ID's key, without their proofs.
    await env.db.execute(
        "INSERT INTO {{tables.did_aw_mappings}} (did_aw, current_did_key)"
        " VALUES ($1, $2)",
        did_aw,
        keys[-1],
    )
    for seq, key in enumerate(keys, start=1):
        await env.db.execute(
            "INSERT INTO {{tables.did_aw_log}} (did_aw, seq, operation, new_did_key,"
            " entry_hash, state_hash, authorized_by, signature, timestamp)"
            " VALUES ($1, $2, 'x', $3, $4, 'x', 'x', 'x', 'x')",
            did_aw,
            seq,
            key,
            f"{did_aw}-{seq}",
        )


async def test_a_new_key_of_a_permanent_id_takes_the_time_over(controller_app):
    env = controller_app
    old, new, since = keypair(), keypair(), _at(hours=2)
    did_aw = stable_id_from_did_key(old[1])
    first = await _registered(
        env, certificate_body(env, alias="m", member=old, did_aw=did_aw)
    )
    await _log(env, did_aw, old[1], new[1])
    body = certificate_body(env, alias="m", member=new, did_aw=did_aw)
    act = {"replaces": first, "effective_from": since}
    await _registration_refused(env, "member_not_trusted", body, **act)
    own = {"did_key": new[1], "since": None}
    second = await _registered(env, body, **act, trust_again=[own])
    assert (await _status(env, first))["not_trusted_since"] == _iso(since)
    assert (await _status(env, second))["not_trusted_since"] is None


async def test_the_list_gives_the_words_in_their_order(controller_app):
    env = controller_app
    member = keypair()
    first = await _registered(env, certificate_body(env, alias="m", member=member))
    await _registered(env, certificate_body(env, alias="o"))
    await _times(env, first, effective_from=_at(hours=2))
    whole = await _list(env)
    assert [entry["certificate_id"] for entry in whole["revocations"]] == [first]
    assert [word["kind"] for word in whole["key_words"]] == ["named", "effective_from"]
    assert {word["certificate_id"] for word in whole["key_words"]} == {first}

    # Only what is new after a position, and page by page.
    again = {"did_key": member[1], "since": None}
    await _times(env, first, trust_again=[again], effective_from=NEVER)
    newer = await _list(env, after=whole["position"])
    assert newer["after"] == whole["position"]
    assert [word["kind"] for word in newer["key_words"]] == [
        "trust_again",
        "effective_from",
    ]
    for start in ({}, {"after": whole["position"]}):
        expected = (await _list(env, **start))["key_words"]
        page = await _list(env, limit=1, **start)
        key_words = page["key_words"]
        while page["has_more"]:
            page = await _list(env, limit=1, cursor=page["next_cursor"], **start)
            assert len(page["key_words"]) + len(page["revocations"]) <= 1
            key_words = key_words + page["key_words"]
        assert key_words == expected
    broken = encode_cursor({"words_from": "x"})
    response = await env.client.get(f"{BASE}/revocations", params={"cursor": broken})
    assert response.status_code == 400

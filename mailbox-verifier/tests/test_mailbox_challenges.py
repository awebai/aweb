"""The public mailbox verifier interface (docs/id-certificates.md, "Mailbox
verifier interface"): Bob's own key starts a challenge for his exact request,
the verifier mails a code to the invited address, and the same key completes
it for a statement the issuer checks with the verifier's pinned key."""

import os
import uuid

import pytest
from awid.id_certificate_request import key_fingerprint
from awid.mailbox_verification import verify_mailbox_statement
from conftest import BASE_URL, ISSUER, START, b64url, complete, signed, start, subject


def verified(world, bob, raw, *, address="bob@example.com"):
    return verify_mailbox_statement(
        raw,
        verifier=BASE_URL,
        verifier_key=world.store.public_key(),
        audience=ISSUER,
        request=bob.request,
        address=address,
        now=world.clock(),
    )


async def test_bobs_key_completes_the_challenge_for_a_statement_about_his_request(
    world,
):
    bob = await subject()
    started = await start(world, bob)
    assert started.status_code == 202, started.text
    answer = started.json()
    assert set(answer) == {"challenge_id", "expires_at", "code_digits"}
    assert answer["code_digits"] == 12
    [mail] = world.inbox.to("bob@example.com")
    text = mail.get_content()
    assert ISSUER in text and key_fingerprint(bob.key) in text
    assert "http" not in text.replace(ISSUER, "")
    code = world.inbox.code("bob@example.com")

    done = await complete(world, bob, answer["challenge_id"], code)
    assert done.status_code == 200, done.text
    statement = verified(world, bob, done.content)
    assert statement["verified_at"] == world.clock().strftime("%Y-%m-%dT%H:%M:%SZ")

    world.clock.advance(hours=23)
    again = await complete(world, bob, answer["challenge_id"], code)
    assert again.status_code == 200 and again.content == done.content


async def test_a_code_with_leading_zeros_is_kept_as_text(world, monkeypatch):
    from aweb_mailbox_verifier import challenges

    monkeypatch.setattr(challenges.secrets, "randbelow", lambda _n: 42)
    bob = await subject()
    challenge = (await start(world, bob)).json()["challenge_id"]
    assert world.inbox.code("bob@example.com") == "000000000042"
    assert (await complete(world, bob, challenge, "42")).status_code == 409
    assert (await complete(world, bob, challenge, "000000000042")).status_code == 200


async def test_only_the_requests_own_key_starts_or_completes(world):
    bob, mallory = await subject(), await subject()
    refused = await start(world, bob, as_=mallory)
    assert refused.status_code == 401 and refused.json() == {
        "code": "possession_unproved"
    }
    assert world.inbox.messages == []

    challenge = (await start(world, bob)).json()["challenge_id"]
    code = world.inbox.code("bob@example.com")
    other = await complete(world, bob, challenge, code, as_=mallory)
    assert other.status_code == 401 and other.json() == {"code": "possession_unproved"}
    statement = await complete(world, bob, challenge, code)
    assert statement.status_code == 200
    later = await complete(world, bob, challenge, code, as_=mallory)
    assert later.status_code == 401


async def test_a_did_aw_claim_or_a_call_for_another_audience_is_not_a_bare_key_call(
    world,
):
    bob = await subject()
    body = {
        "issuer": ISSUER,
        "address": "bob@example.com",
        "request": b64url(bob.request),
    }
    claimed = await signed(
        world.client,
        START,
        body,
        seed=bob.seed,
        key=bob.key,
        did_aw="did:aw:2e2SPDJNyxg5Dt6EFJX3Tcn8Tauj",
    )
    assert claimed.status_code == 401
    elsewhere = await signed(
        world.client,
        START,
        body,
        seed=bob.seed,
        key=bob.key,
        audience="https://other.example",
    )
    assert elsewhere.status_code == 401
    unprefixed = await signed(
        world.client, "/v1/mailbox-challenges", body, seed=bob.seed, key=bob.key
    )
    assert unprefixed.status_code == 404
    assert world.inbox.messages == []


@pytest.mark.parametrize(
    ("change", "status", "code"),
    [
        (lambda b: {**b, "extra": 1}, 400, "malformed"),
        (lambda b: {k: v for k, v in b.items() if k != "issuer"}, 400, "malformed"),
        (lambda b: {**b, "address": 7}, 400, "malformed"),
        (lambda b: {**b, "address": "not an address"}, 400, "request_invalid"),
        (
            lambda b: {**b, "issuer": "https://holder.example.com/path"},
            400,
            "request_invalid",
        ),
        (
            lambda b: {**b, "issuer": "https://Holder.example.com"},
            400,
            "request_invalid",
        ),
        (lambda b: {**b, "request": b["request"] + "="}, 400, "request_invalid"),
        (
            lambda b: {**b, "request": b["request"][:-4] + "AAAA"},
            400,
            "request_invalid",
        ),
    ],
)
async def test_a_start_that_is_not_the_closed_shape_mails_nothing(
    world, change, status, code
):
    bob = await subject()
    body = change(
        {"issuer": ISSUER, "address": "bob@example.com", "request": b64url(bob.request)}
    )
    answer = await signed(world.client, START, body, seed=bob.seed, key=bob.key)
    assert (answer.status_code, answer.json()) == (status, {"code": code})
    assert world.inbox.messages == []


async def test_an_agent_request_is_not_a_human_issue_request(world):
    agent = await subject(kind="agent")
    answer = await start(world, agent)
    assert (answer.status_code, answer.json()) == (400, {"code": "request_invalid"})


async def test_five_wrong_codes_consume_the_challenge(world):
    bob = await subject()
    challenge = (await start(world, bob)).json()["challenge_id"]
    code = world.inbox.code("bob@example.com")
    wrong = "1" * 12 if code != "1" * 12 else "2" * 12
    for left in (4, 3, 2, 1):
        answer = await complete(world, bob, challenge, wrong)
        assert (answer.status_code, answer.json()) == (
            409,
            {"code": "code_wrong", "attempts_left": left},
        )
    fifth = await complete(world, bob, challenge, wrong)
    assert (fifth.status_code, fifth.json()) == (410, {"code": "attempts_exhausted"})
    after = await complete(world, bob, challenge, code)
    assert (after.status_code, after.json()) == (410, {"code": "attempts_exhausted"})


async def test_a_wrong_code_on_a_completed_challenge_discloses_nothing(world):
    bob = await subject()
    challenge = (await start(world, bob)).json()["challenge_id"]
    code = world.inbox.code("bob@example.com")
    assert (await complete(world, bob, challenge, code)).status_code == 200
    wrong = "1" * 12 if code != "1" * 12 else "2" * 12
    answer = await complete(world, bob, challenge, wrong)
    assert (answer.status_code, answer.json()) == (
        409,
        {"code": "code_wrong", "attempts_left": 0},
    )


async def test_ten_wrong_codes_a_day_throttle_that_key_at_that_address_only(world):
    bob, mallory = await subject(), await subject()
    for _ in range(2):
        challenge = (await start(world, mallory, address="bob@example.com")).json()[
            "challenge_id"
        ]
        for _ in range(5):
            await complete(world, mallory, challenge, "9" * 11 + "8")
        world.clock.advance(minutes=1)
    challenge = (await start(world, mallory, address="bob@example.com")).json()[
        "challenge_id"
    ]
    throttled = await complete(
        world, mallory, challenge, world.inbox.code("bob@example.com")
    )
    assert throttled.status_code == 429 and throttled.json()["code"] == "throttled"
    assert 0 < throttled.json()["retry_after"] <= 24 * 3600

    owner = (await start(world, bob)).json()["challenge_id"]
    assert (
        await complete(world, bob, owner, world.inbox.code("bob@example.com"))
    ).status_code == 200


async def test_mail_is_limited_per_address_per_key_and_per_client(world):
    bob = await subject()
    for _ in range(5):
        assert (await start(world, bob)).status_code == 202
    sixth = await start(world, bob)
    assert sixth.status_code == 429 and sixth.json()["code"] == "throttled"
    assert sixth.json()["retry_after"] == 3600
    world.clock.advance(minutes=30)
    assert (await start(world, bob)).json()["retry_after"] == 1800
    assert len(world.inbox.to("bob@example.com")) == 5

    others = [await subject() for _ in range(4)]
    world.clock.advance(hours=1)
    for n, other in enumerate(others):
        for m in range(5):
            answer = await start(world, other, address=f"p{n}{m}@example.com")
            assert answer.status_code == 202, (n, m)
    client_limit = await start(world, bob, address="fresh@example.com")
    assert client_limit.status_code == 429


async def test_an_unused_challenge_expires(world):
    bob = await subject()
    started = (await start(world, bob)).json()
    world.clock.advance(minutes=15)
    answer = await complete(
        world, bob, started["challenge_id"], world.inbox.code("bob@example.com")
    )
    assert (answer.status_code, answer.json()) == (410, {"code": "challenge_expired"})


async def test_after_retention_a_completed_challenge_is_unknown_and_never_signed_again(
    world,
):
    bob = await subject()
    challenge = (await start(world, bob)).json()["challenge_id"]
    code = world.inbox.code("bob@example.com")
    assert (await complete(world, bob, challenge, code)).status_code == 200
    world.clock.advance(hours=24)
    world.store.forget_expired(world.clock())
    answer = await complete(world, bob, challenge, code)
    assert (answer.status_code, answer.json()) == (404, {"code": "challenge_unknown"})
    unknown = await complete(world, bob, str(uuid.uuid4()), code)
    assert unknown.status_code == 404
    malformed = await complete(world, bob, "not-a-challenge", code)
    assert (malformed.status_code, malformed.json()) == (400, {"code": "malformed"})


async def test_a_verifier_that_cannot_read_its_record_answers_unavailable(world):
    bob = await subject()
    challenge = (await start(world, bob)).json()["challenge_id"]
    code = world.inbox.code("bob@example.com")
    database = world.store.directory / "verifier.sqlite"
    os.chmod(database, 0o000)
    try:
        answer = await complete(world, bob, challenge, code)
    finally:
        os.chmod(database, 0o600)
    assert (answer.status_code, answer.json()) == (503, {"code": "unavailable"})
    assert (await complete(world, bob, challenge, code)).status_code == 200


async def test_a_relay_that_refuses_the_mail_leaves_no_challenge(world):
    from aweb_mailbox_verifier.mail import SMTPRelay

    bob = await subject()
    world_relay = world.client._transport.app.state.verifier
    working = world_relay.relay
    world_relay.relay = SMTPRelay(
        host="127.0.0.1", port=1, sender="verifier@verifier.example"
    )
    try:
        answer = await start(world, bob)
    finally:
        world_relay.relay = working
    assert (answer.status_code, answer.json()) == (503, {"code": "unavailable"})
    assert world.store.challenge_count() == 0


async def test_a_spent_wrong_code_budget_still_returns_the_original_but_signs_nothing_new(
    world,
):
    bob = await subject()
    challenge = (await start(world, bob)).json()["challenge_id"]
    code = world.inbox.code("bob@example.com")
    original = await complete(world, bob, challenge, code)
    assert original.status_code == 200
    wrong = "1" * 12 if code != "1" * 12 else "2" * 12
    for _ in range(10):
        answer = await complete(world, bob, challenge, wrong)
        assert answer.status_code == 409
    throttled = await complete(world, bob, challenge, wrong)
    assert throttled.status_code == 429

    replay = await complete(world, bob, challenge, code)
    assert replay.status_code == 200 and replay.content == original.content

    fresh = (await start(world, bob)).json()["challenge_id"]
    refused = await complete(world, bob, fresh, world.inbox.code("bob@example.com"))
    assert refused.status_code == 429 and refused.json()["code"] == "throttled"

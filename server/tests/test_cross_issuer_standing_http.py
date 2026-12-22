"""Cross-issuer standing through two real registries and the real aweb app.

docs/team-auth-envelope-v2.md, "Ordinary member standing": when the member's
nearest registered identity selects a registry other than its team's, the
ordinary request carries [team statement, ID statement], each checked against
its own registry's feed; cross-issuer connect carries [ID statement] only as
the source of the handle it records. docs/aweb-sot.md:256-275 names the
qualification cases.
"""

from __future__ import annotations

import asyncio
import socket
import subprocess
import time
from datetime import timedelta

import httpx
import pytest
import pytest_asyncio

from awid.did import public_key_from_did
from awid.member_standing import RegistryFeedReader
from awid.registry import CachedRegistryClient
from aweb import standing_admission
from aweb.standing_admission import StandingFeeds
from cross_issuer_stack import ID_DOMAIN, ID_ORIGIN, TEAM_ORIGIN, cross_issuer_stack


@pytest.fixture(scope="module")
def redis_url():
    """This module's own redis-server: no persistence, a free loopback port."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = subprocess.Popen(
        [
            "redis-server",
            "--bind",
            "127.0.0.1",
            "--port",
            str(port),
            "--save",
            "",
            "--appendonly",
            "no",
        ],
        stdout=subprocess.DEVNULL,
    )
    try:
        for _ in range(300):
            with socket.socket() as attempt:
                if attempt.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.01)
        yield f"redis://127.0.0.1:{port}/0"
    finally:
        server.terminate()
        server.wait(timeout=5)


@pytest_asyncio.fixture
async def stack(shared_test_pool, redis_url, monkeypatch):
    monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
    monkeypatch.setenv("AWID_DATABASE_URL", "postgresql://unused/test")
    monkeypatch.setenv(
        "AWID_SERVICE_TOKEN", "cross-issuer-tests-disposable-service-token"
    )
    async with cross_issuer_stack(shared_test_pool, redis_url) as env:
        yield env


async def _connected(stack, alias="gina"):
    """A global member at ID_ORIGIN connected to the team at TEAM_ORIGIN."""
    member = await stack.global_member(alias)
    id_statement = await stack.id_statement(member)
    await stack.follow(ID_ORIGIN, id_statement)
    response = await stack.connect(member, standing=[id_statement])
    assert response.status_code == 200, response.text
    return member, id_statement


async def _both(stack, member):
    team = await stack.team_statement(member)
    identity = await stack.id_statement(member)
    await stack.follow(TEAM_ORIGIN, team)
    await stack.follow(ID_ORIGIN, identity)
    return team, identity


def _code(response):
    return response.json()["detail"]["code"]


@pytest.mark.asyncio
async def test_a_cross_issuer_member_is_admitted_with_both_statements(stack):
    member, id_statement = await _connected(stack)
    row = await stack.row(member)
    assert row["standing_issuer"] == TEAM_ORIGIN
    assert row["standing_identity_issuer"] == ID_ORIGIN
    assert row["standing_id_handle"] == id_statement["handle"]

    team, identity = await _both(stack, member)
    response = await stack.get_team(member, [team, identity])

    assert response.status_code == 200, response.text


@pytest.mark.asyncio
async def test_the_team_statement_alone_does_not_admit_a_cross_issuer_member(stack):
    member, _ = await _connected(stack)
    team, _identity = await _both(stack, member)

    response = await stack.get_team(member, [team])

    assert response.status_code == 401, response.text
    assert _code(response) == "standing_invalid"
    # The words say what is missing and who keeps it, not to fetch it
    # (aweb-adyx.43.3.1); a malformed array keeps the shape detail.
    assert "carries none" in response.json()["detail"]["message"]
    malformed = await stack.get_team(member, [team, team, team])
    assert _code(malformed) == "standing_invalid"
    assert "carries none" not in malformed.json()["detail"]["message"]
    assert "standing must be an array" in malformed.json()["detail"]["message"]


@pytest.mark.asyncio
async def test_statements_out_of_order_or_from_the_wrong_registry_refuse(stack):
    member, _ = await _connected(stack)
    team, identity = await _both(stack, member)

    # A statement signed by the other registry fails its signature under this
    # slot's registry key; the shared verifier answers that, for an unpinned
    # key, by re-reading the key outside the request.
    for standing in ([identity, team], [team, team], [identity, identity]):
        response = await stack.get_team(member, standing)
        assert response.status_code == 503, (standing, response.text)
        assert _code(response) == "standing_unavailable"
        assert "registry key is being re-read" in response.text
    admitted = await stack.get_team(member, [team, identity])
    assert admitted.status_code == 200, admitted.text


@pytest.mark.asyncio
async def test_removal_at_the_team_issuer_denies(stack):
    member, _ = await _connected(stack)
    team, identity = await _both(stack, member)
    assert (await stack.get_team(member, [team, identity])).status_code == 200

    await stack.revoke_team_certificate(member)
    await stack.sync()

    response = await stack.get_team(member, [team, identity])
    assert response.status_code == 403, response.text
    assert _code(response) == "standing_denied"


@pytest.mark.asyncio
async def test_a_stale_identity_feed_refuses_only_its_members(stack):
    member, _ = await _connected(stack)
    local = await stack.local_member("lena")
    assert (await stack.connect(local)).status_code == 200
    team, identity = await _both(stack, member)
    local_team = await stack.team_statement(local)

    stack.clock.advance(timedelta(seconds=31))
    await stack.followers[TEAM_ORIGIN].sync_once()

    refused = await stack.get_team(member, [team, identity])
    assert refused.status_code == 503, refused.text
    assert _code(refused) == "standing_unavailable"
    admitted = await stack.get_team(local, [local_team])
    assert admitted.status_code == 200, admitted.text


@pytest.mark.asyncio
async def test_an_expired_identity_statement_refuses(stack):
    member, _ = await _connected(stack)
    identity = await stack.id_statement(member)
    await stack.follow(ID_ORIGIN, identity)
    stack.clock.advance(timedelta(minutes=31))
    team = await stack.team_statement(member)
    await stack.follow(TEAM_ORIGIN, team)
    await stack.sync()

    response = await stack.get_team(member, [team, identity])

    assert response.status_code == 401, response.text
    assert _code(response) == "standing_invalid"
    renewed = await stack.id_statement(member)
    admitted = await stack.get_team(member, [team, renewed])
    assert admitted.status_code == 200, admitted.text


@pytest.mark.asyncio
async def test_a_connect_without_the_id_statement_records_no_handle_and_ordinary_refuses(
    stack,
):
    member = await stack.global_member("nora")
    assert (await stack.connect(member)).status_code == 200
    assert (await stack.row(member))["standing_id_handle"] is None

    team, identity = await _both(stack, member)
    response = await stack.get_team(member, [team, identity])

    assert response.status_code == 403, response.text
    assert _code(response) == "standing_denied"


@pytest.mark.asyncio
@pytest.mark.parametrize("required", [False, True])
async def test_another_registrys_feed_is_followed_only_where_standing_is_required(
    stack, monkeypatch, required
):
    monkeypatch.setenv("AWEB_MEMBER_STANDING", str(required).lower())
    member = await stack.global_member("jan")
    id_statement = await stack.id_statement(member)
    followed = []

    def reader_for(issuer):
        followed.append(issuer)
        return RegistryFeedReader(stack.registry_client, issuer)

    feeds = StandingFeeds(clock=stack.clock.interval, reader_for=reader_for)
    stack.app.state.standing_feeds = feeds
    try:
        response = await stack.connect(member, standing=[id_statement])
    finally:
        await feeds.aclose()
    if required:
        # The first connect finds the feed cold and reads it at once.
        assert response.status_code == 200, response.text
        assert followed == [ID_ORIGIN]
        assert (await stack.row(member))["standing_id_handle"] == id_statement["handle"]
    else:
        assert response.status_code == 200, response.text
        assert followed == []
        assert (await stack.row(member))["standing_id_handle"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize("exemption", ["home", "pin", "none"])
async def test_named_followers_renew_their_slot_until_idle(
    stack, monkeypatch, exemption
):
    monkeypatch.setattr(standing_admission, "MAX_NAMED_REGISTRIES_FOLLOWED", 1)
    idle = standing_admission.NAMED_REGISTRY_IDLE_SECONDS
    moment = 100.0
    polled = asyncio.Event()
    created = []
    home = TEAM_ORIGIN if exemption == "home" else None
    pins = {}
    if exemption == "pin":
        team_key = await stack.registry_client.registry_signing_key(
            registry_url=TEAM_ORIGIN
        )
        pins[TEAM_ORIGIN] = public_key_from_did(team_key)

    def clock():
        polled.set()
        return moment

    def reader_for(issuer):
        created.append(issuer)
        return RegistryFeedReader(stack.registry_client, issuer)

    feeds = StandingFeeds(
        clock=stack.clock.interval,
        reader_for=reader_for,
        poll_interval=0.001,
        home=home,
        pins=pins,
        monotonic=clock,
    )
    try:
        first = feeds.follower(ID_ORIGIN)
        assert first is not None
        first_task = feeds._tasks[ID_ORIGIN]
        async with asyncio.timeout(5):
            while first.registry_key is None:
                await asyncio.sleep(0.001)
        expected_key = await stack.registry_client.registry_signing_key(
            registry_url=ID_ORIGIN
        )
        assert first.registry_key == public_key_from_did(expected_key)
        exempt = feeds.follower(TEAM_ORIGIN)
        alternate = "https://unused-registry.test"
        assert feeds.follower(alternate) is None
        if exemption == "none":
            assert exempt is None
            assert created == [ID_ORIGIN]
        else:
            assert exempt is not None
            assert created == [ID_ORIGIN, TEAM_ORIGIN]

        moment += idle - 1
        assert feeds.follower(ID_ORIGIN) is first
        polled.clear()
        moment += 2
        await asyncio.wait_for(polled.wait(), timeout=5)
        assert not first_task.done()
        assert feeds.follower(alternate) is None

        moment += idle
        await asyncio.wait_for(first_task, timeout=5)
        assert ID_ORIGIN not in feeds._tasks
        assert ID_ORIGIN not in feeds._followers
        replacement = feeds.follower(TEAM_ORIGIN)
        assert replacement is not None
        if exempt is not None:
            assert replacement is exempt
            replacement = feeds.follower(ID_ORIGIN)
            assert replacement is not None and replacement is not first
        assert alternate not in created
    finally:
        await feeds.aclose()
    assert not feeds._tasks and not feeds._followers and not feeds._last_needed


@pytest.mark.asyncio
async def test_a_connect_with_a_wrong_id_statement_refuses_and_records_nothing(stack):
    member = await stack.global_member("otto")
    other = await stack.global_member("pia")
    other_statement = await stack.id_statement(other)
    team = await stack.team_statement(member)
    await stack.follow(ID_ORIGIN, other_statement)

    response = await stack.connect(member, standing=[other_statement])
    assert response.status_code == 401, response.text
    assert _code(response) == "standing_invalid"
    response = await stack.connect(member, standing=[team])
    assert response.status_code == 503, response.text
    assert "ID statement: the registry key is being re-read" in response.text
    assert await stack.row(member) is None


@pytest.mark.asyncio
async def test_a_same_issuer_member_carries_one_statement_and_records_no_handle(stack):
    local = await stack.local_member("lena")
    assert (await stack.connect(local)).status_code == 200
    row = await stack.row(local)
    assert row["standing_issuer"] == TEAM_ORIGIN
    assert row["standing_id_handle"] is None
    team = await stack.team_statement(local)
    await stack.follow(TEAM_ORIGIN, team)

    assert (await stack.get_team(local, [team])).status_code == 200
    refused = await stack.get_team(local, [team, team])
    assert refused.status_code == 401, refused.text
    assert _code(refused) == "standing_invalid"


@pytest.mark.asyncio
@pytest.mark.parametrize("expire", [False, True], ids=["fresh", "expires-in-the-wait"])
async def test_an_id_statement_cannot_age_out_before_its_handle_is_recorded(
    stack, expire
):
    """Connect re-decides the carried ID statement after the member-row wait."""
    from uuid import UUID

    member = await stack.global_member("late")
    assert (await stack.connect(member)).status_code == 200
    assert (await stack.row(member))["standing_id_handle"] is None
    identity = await stack.id_statement(member)
    stack.clock.advance(timedelta(minutes=29, seconds=57))
    await stack.follow(ID_ORIGIN, identity)
    async with asyncio.TaskGroup() as tasks:
        async with stack.db.transaction() as holder:
            await holder.execute(
                "SELECT agent_id FROM {{tables.agents}} WHERE agent_id=$1 FOR UPDATE",
                UUID(member.agent_id),
            )
            pending = tasks.create_task(stack.connect(member, standing=[identity]))
            async with asyncio.timeout(5):
                while not await stack.db.fetch_val(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE datname=current_database() AND wait_event_type='Lock' "
                    "AND query LIKE '%agents%' AND query LIKE '%FOR UPDATE%'"
                ):
                    assert not pending.done(), "connect never waited for the member row"
                    await asyncio.sleep(0.01)
            if expire:
                stack.clock.advance(timedelta(seconds=4))
        response = await pending
    row = await stack.row(member)
    assert response.status_code == (401 if expire else 200), (
        response.text,
        row["standing_id_handle"],
    )
    if expire:
        assert _code(response) == "standing_invalid"
        assert row["standing_id_handle"] is None
    else:
        assert row["standing_id_handle"] == identity["handle"]


# -- a private home team whose member's identity is registered elsewhere -----
#
# The server's home is TEAM_ORIGIN; the member's did:aw and ID certificate are
# at ID_ORIGIN. Its verified chain selects ID_ORIGIN, where the server reads
# the member's key and enrollment, which must agree with the chain
# (docs/id-certificates.md:965-1011).


@pytest_asyncio.fixture
async def home_team_stack(shared_test_pool, redis_url, monkeypatch):
    monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
    monkeypatch.setenv("AWID_DATABASE_URL", "postgresql://unused/test")
    monkeypatch.setenv(
        "AWID_SERVICE_TOKEN", "cross-issuer-tests-disposable-service-token"
    )
    async with cross_issuer_stack(
        shared_test_pool, redis_url, home=TEAM_ORIGIN, team_visibility="private"
    ) as env:
        yield env


class _EnrollmentObservation(httpx.AsyncBaseTransport):
    """ID_ORIGIN's answers, except one did:aw's key read reports it unenrolled.

    Only the id_tree field of that one response changes; the key and every
    other answer, the chain status included, are the registry's own.
    """

    def __init__(self, inner: httpx.AsyncBaseTransport, did_aw: str) -> None:
        self.inner = inner
        self.path = f"/v1/did/{did_aw}/key"
        self.observed: list[tuple[object, object]] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = await self.inner.handle_async_request(request)
        if request.method != "GET" or request.url.path != self.path:
            return response
        await response.aread()
        body = response.json()
        raw = body.get("id_tree")
        body["id_tree"] = {"enrolled": False}
        self.observed.append((raw, body["id_tree"]))
        headers = {
            name: value
            for name, value in response.headers.items()
            if name.lower() not in {"content-length", "content-encoding"}
        }
        return httpx.Response(response.status_code, headers=headers, json=body)


async def _home_team_connect(stack, member):
    id_statement = await stack.id_statement(member)
    await stack.follow(ID_ORIGIN, id_statement)
    return id_statement, await stack.connect(
        member, standing=[id_statement], chain=True
    )


@pytest.mark.asyncio
async def test_a_foreign_identity_connects_to_a_private_home_team_and_records_its_handle(
    home_team_stack,
):
    stack = home_team_stack
    member = await stack.global_member("hugo")
    id_statement, response = await _home_team_connect(stack, member)

    assert response.status_code == 200, response.text
    row = await stack.row(member)
    assert row["standing_issuer"] == TEAM_ORIGIN
    assert row["standing_identity_issuer"] == ID_ORIGIN
    assert row["standing_id_handle"] == id_statement["handle"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer",
    [b"<html>", b"[]", b'{"v": ' + b"[" * 100_000 + b"]" * 100_000 + b"}"],
    ids=["not JSON", "not an object", "nested too deeply"],
)
async def test_a_selected_registrys_malformed_answer_refuses(home_team_stack, answer):
    stack = home_team_stack
    member = await stack.global_member("jude")
    id_statement = await stack.id_statement(member)
    await stack.follow(ID_ORIGIN, id_statement)
    real, answered = stack.routed.by_origin[ID_ORIGIN], []

    async def answering(request):
        if request.url.path != "/v1/id-certificates/status":
            return await real.handle_async_request(request)
        answered.append(request.url.path)
        return httpx.Response(200, content=answer)

    stack.routed.by_origin[ID_ORIGIN] = httpx.MockTransport(answering)
    home = stack.registry_client
    # The client a server runs with.
    caching = CachedRegistryClient(
        home.registry_url,
        stack.app.state.redis,
        transport=home.transport,
        service_token=home.service_token,
        domain_verifier=home._domain_verifier,
        domain_registry_resolver=home.domain_registry_resolver,
    )
    stack.app.state.awid_registry_client = caching
    try:
        response = await stack.connect(member, standing=[id_statement], chain=True)
    finally:
        await caching.aclose()

    assert answered
    assert response.status_code == 503, response.text
    assert response.json()["detail"] == "evidence_unavailable"
    assert await stack.row(member) is None


@pytest.mark.asyncio
async def test_a_selected_registry_enrollment_that_disagrees_with_the_chain_refuses(
    home_team_stack,
):
    stack = home_team_stack
    member = await stack.global_member("iris")
    observation = _EnrollmentObservation(
        stack.routed.by_origin[ID_ORIGIN], member.did_aw
    )
    stack.routed.by_origin[ID_ORIGIN] = observation

    _, response = await _home_team_connect(stack, member)

    assert observation.observed, "the server never read the member's key at ID_ORIGIN"
    for raw, changed in observation.observed:
        assert raw == {"enrolled": True, "domain": ID_DOMAIN}
        assert changed == {"enrolled": False}
    assert response.status_code == 403, response.text
    assert response.json()["detail"] == "identity_binding_mismatch"
    assert response.json()["message"].startswith(
        "The claimed identity and signing key do not match."
    )
    assert await stack.row(member) is None

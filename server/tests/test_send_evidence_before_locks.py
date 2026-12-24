"""A send never holds a database connection, transaction or row lock while it reads the registry.

Native sends keep their policy decision through the message commit and rerun it
under the transaction's locks (docs/identity-messaging-contract.md:91-108). The
certificate standing it uses comes from the registry; it is read once per
request before the transaction (docs/aweb-sot.md:522-537 bounds its age), and
under the locks a certificate the evidence does not cover is read again outside
the transaction, never borrowed from another (aweb-aegq).
"""

from __future__ import annotations

import asyncio
import base64
import contextvars
import json
from dataclasses import replace

import httpx
import pytest
from awid.registry import RegistryClient
from awid.team_certificate import issue_team_certificate

from aweb.application_state import application_registry_client
from aweb.request_evidence import (
    EvidenceMiss,
    RequestEvidence,
    read_request_evidence,
    request_evidence,
)
from awid_service.testing import FIXTURE_CLIENT_SECONDS
from test_current_member_selector_surfaces import _admit, _http
from test_dashboard_privacy import TEAM
from test_dashboard_privacy import privacy_app as privacy_app
from test_team_key_pinning import pinning as pinning

__all__ = ["pinning"]

SERVICE_TOKEN = "privacy-tests-disposable-service-token"


class HeldRevocationRead(httpx.AsyncBaseTransport):
    """The real registry, except that each team-revocations read waits until released."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner
        self.armed = False
        self.waiting: asyncio.Queue[asyncio.Event] = asyncio.Queue()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if (
            self.armed
            and request.method == "GET"
            and request.url.path.endswith("/revocations")
        ):
            release = asyncio.Event()
            await self.waiting.put(release)
            await release.wait()
        return await self._inner.handle_async_request(request)

    async def next_read(self, sending: asyncio.Task) -> asyncio.Event | None:
        """The next held read, or None once the send has finished."""
        getting = asyncio.ensure_future(self.waiting.get())
        async with asyncio.timeout(5):
            done, _ = await asyncio.wait(
                {getting, sending}, return_when=asyncio.FIRST_COMPLETED
            )
        if getting in done:
            return getting.result()
        getting.cancel()
        return None


async def held_registry(env) -> HeldRevocationRead:
    held = HeldRevocationRead(env.registry.transport)
    env.app.state.awid_registry_client = RegistryClient(
        registry_url="http://registry.test",
        transport=held,
        service_token=SERVICE_TOKEN,
        domain_verifier=env.registry.namespace_authority,
        timeout_seconds=FIXTURE_CLIENT_SECONDS,
    )
    return held


async def eventually(predicate, *, seconds: float = 2.0) -> bool:
    """Whether ``predicate`` holds at some moment within ``seconds``."""
    async with asyncio.timeout(seconds):
        while not await predicate():
            await asyncio.sleep(0.02)
    return True


async def team_members(env):
    sender = await _admit(env, "evidencesender", global_identity=True)
    recipient = await _admit(env, "evidencerecipient", global_identity=True)
    # A restricted recipient: delivery needs the current shared-team fact, so
    # the decision reads both members' certificate standing.
    preference = await _http(
        env,
        recipient,
        "PATCH",
        "/v1/agents/me/inbound-mode",
        {"inbound_mode": "team_and_contacts"},
        identity_only=False,
    )
    assert preference.status_code == 200, preference.text
    return sender, recipient


async def send_request(env, sender, recipient, kind):
    if kind == "mail":
        return "/v1/messages", {"to_address": recipient.address, "body": "evidence"}
    if kind == "chat":
        return "/v1/chat/sessions", {
            "to_addresses": [recipient.address],
            "message": "evidence",
        }
    first = await _http(
        env,
        sender,
        "POST",
        "/v1/messages",
        {"to_address": recipient.address, "body": "thread"},
        identity_only=True,
    )
    assert first.status_code == 200, first.text
    return "/v1/messages", {
        "conversation_id": first.json()["conversation_id"],
        "body": "evidence",
    }


async def stored_count(env, kind) -> int:
    table = "chat_messages" if kind == "chat" else "messages"
    return await env.db.fetch_value(f"SELECT COUNT(*) FROM {{{{tables.{table}}}}}")


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["mail", "mail-continuation", "chat"])
async def test_a_send_waiting_on_the_registry_holds_no_connection_or_transaction(
    pinning, shared_test_pool, kind
):
    env = pinning
    sender, recipient = await team_members(env)
    path, payload = await send_request(env, sender, recipient, kind)
    before = await stored_count(env, kind)
    held = await held_registry(env)
    held.armed = True
    sending = asyncio.create_task(
        _http(env, sender, "POST", path, payload, identity_only=True)
    )

    async def no_connection_checked_out() -> bool:
        return shared_test_pool.get_size() == shared_test_pool.get_idle_size()

    async def no_open_transaction() -> bool:
        return not await env.db.fetch_value(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() AND state LIKE 'idle in transaction%'"
        )

    held_reads = 0
    # Every registry read the send makes is held in turn; while each waits, the
    # send holds no pooled connection and no transaction (with its row locks).
    while (release := await held.next_read(sending)) is not None:
        held_reads += 1
        try:
            assert await eventually(no_connection_checked_out)
            assert await eventually(no_open_transaction)
        finally:
            release.set()
    assert held_reads >= 1
    sent = await sending
    assert sent.status_code == 200, sent.text
    assert await stored_count(env, kind) == before + 1


@pytest.mark.asyncio
async def test_a_certificate_reissued_after_the_evidence_is_decided_on_its_own_standing(
    pinning, monkeypatch
):
    env = pinning
    sender, recipient = await team_members(env)
    before = await stored_count(env, "mail")
    issued = json.loads(base64.b64decode(recipient.certificate))["certificate_id"]
    reissued = f"{issued}-reissued"
    name, domain = TEAM.split(":", 1)
    registry = application_registry_client(env.app.state)

    async def reissue() -> None:
        # The member is reissued a certificate (the registry keeps one active
        # certificate per alias) and presents it: the server moves the
        # member's row to it. Then the reissued certificate is revoked.
        await registry.revoke_team_certificate(
            domain, name, team_controller_signing_key=env.team_sk, certificate_id=issued
        )
        fields = {
            "member_did_key": recipient.did,
            "member_did_aw": recipient.stable,
            "member_address": recipient.address,
            "alias": recipient.alias,
            "identity_scope": "global",
        }
        _, certificate = issue_team_certificate(
            team_id=TEAM,
            team_signing_key=env.team_sk,
            certificate_id=reissued,
            **fields,
        )
        await registry.register_team_certificate(
            domain,
            name,
            team_controller_signing_key=env.team_sk,
            certificate_id=reissued,
            certificate=certificate,
            **fields,
        )
        presented = await _http(
            env,
            replace(recipient, certificate=certificate),
            "GET",
            "/v1/messages/inbox",
        )
        assert presented.status_code == 200, presented.text
        assert (
            await env.db.fetch_value(
                "SELECT certificate_id FROM {{tables.agents}} WHERE agent_id = $1",
                recipient.id,
            )
            == reissued
        )
        await registry.revoke_team_certificate(
            domain,
            name,
            team_controller_signing_key=env.team_sk,
            certificate_id=reissued,
        )

    sealed_commit = RequestEvidence.commit
    misses = []

    async def commit_after_reissue(evidence, commit):
        # Between the preflight and the sealed commit: the evidence now holds
        # the original certificate as active. The reissue runs as its own
        # request, outside this send's evidence.
        await asyncio.create_task(reissue(), context=contextvars.Context())

        async def counted():
            try:
                return await commit()
            except EvidenceMiss:
                misses.append(True)
                raise

        return await sealed_commit(evidence, counted)

    monkeypatch.setattr(RequestEvidence, "commit", commit_after_reissue)
    refused = await _http(
        env,
        sender,
        "POST",
        "/v1/messages",
        {"to_address": recipient.address, "body": "reissued"},
        identity_only=True,
    )
    # The locked row names the reissued certificate, which the evidence does
    # not cover: it is read for itself (revoked), never borrowed from the
    # original's active standing. No shared team, nothing stored.
    assert refused.status_code == 403, refused.text
    assert "verified team members" in refused.text
    assert await stored_count(env, "mail") == before
    assert misses, "the sealed commit never missed"


@pytest.mark.asyncio
async def test_a_sealed_evidence_read_runs_after_the_transaction_rolls_back(pinning):
    """The mechanism every evidence reader uses (standing and contact-domain reads)."""
    env = pinning
    fetched_inside_transaction = []

    async def open_transactions() -> int:
        return await env.db.fetch_value(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() AND state LIKE 'idle in transaction%'"
        )

    async def fetch_contact_domain():
        fetched_inside_transaction.append(await open_transactions())
        return "opted-in"

    attempts = []

    async def commit():
        async with env.db.transaction() as tx:
            await tx.execute("SELECT 1")
            attempts.append("attempt")
            return await read_request_evidence(
                ("contact_domain", "example.test"), fetch_contact_domain
            )

    async with request_evidence() as evidence:
        assert await evidence.commit(commit) == "opted-in"
    assert attempts == ["attempt", "attempt"]
    assert fetched_inside_transaction == [0]


@pytest.mark.asyncio
async def test_a_failed_evidence_read_fails_the_commit_where_it_was_asked(pinning):
    env = pinning

    async def unavailable():
        raise RuntimeError("registry unavailable")

    async def commit():
        async with env.db.transaction() as tx:
            await tx.execute("SELECT 1")
            return await read_request_evidence(("standing", "t", "c"), unavailable)

    async with request_evidence() as evidence:
        with pytest.raises(RuntimeError, match="registry unavailable"):
            await evidence.commit(commit)

"""Who receives a first message to ``<domain>/<name>``.

The identity that the registry gives the address to receives it, wherever it
lives. A member of a team of that domain found by its name alone receives it
only when nobody holds the address (docs/identity-messaging-contract.md). Real
servers and registries.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import json
from uuid import uuid4
from types import SimpleNamespace

from nacl.signing import SigningKey
import pytest

from aweb.application_state import application_registry_client
from aweb.internal_auth import build_internal_auth_header_value
from aweb.mcp.server import create_mcp_app
from aweb.mcp.signing import HostedMessageSigningResult, canonical_signed_payload
from awid.signing import canonical_json_bytes, sign_message
from chat_pair_support import _actor, _connected_team, _effects, _submission, route_pair
from test_actl_fresh_chat import _post

__all__ = ["route_pair"]

KINDS = pytest.mark.parametrize("kind", ["mail", "chat"])


async def _another_team(domain_node, name, server_node):
    """A team of ``domain_node``'s domain, connected to ``server_node``."""
    team = SimpleNamespace(
        **{**vars(domain_node), "team_id": f"{name}:{domain_node.domain}"}
    )
    for field in ("db", "client", "server", "origin"):
        setattr(team, field, getattr(server_node, field))
    await domain_node.registry.add_team(
        team.team_id,
        domain_node.team_did,
        visibility="private",
        namespace_controller=SigningKey(domain_node.team_sk),
    )
    await _connected_team(team.db, team.team_id, domain_node.team_did)
    return team


async def _another_domain(pair, node):
    """A team of a domain of its own, registered with and served by ``node``."""
    domain = f"gamma-{uuid4().hex[:12]}.test"
    pair.dns.records[(f"_awid.{domain}", "TXT")] = [
        f'"awid=v1;controller={node.team_did};registry={node.registry_origin}"',
    ]
    other = SimpleNamespace(**{**vars(node), "domain": domain})
    team = await _another_team(other, "members", node)
    await node.registry_client.update_namespace_delivery_origin(
        domain, node.team_sk, node.origin
    )
    return team


@asynccontextmanager
async def _tools(node, writer, monkeypatch):
    """The hosted tools of ``node``'s service, called as ``writer``."""
    secret = "registered-address-first-secret"
    monkeypatch.setenv("AWEB_TRUST_PROXY_HEADERS", "1")
    monkeypatch.setenv("AWEB_INTERNAL_AUTH_SECRET", secret)
    app = node.server.app
    team_id = writer.node.team_id

    async def signer(**kwargs):
        signed = canonical_signed_payload(dict(kwargs["payload"]))
        return HostedMessageSigningResult(
            from_did=writer.did,
            signing_key_id=writer.did,
            signed_payload=signed,
            signature=sign_message(writer.sk, signed.encode()),
        )

    resources = app.state.native_resources
    mcp = create_mcp_app(
        db_infra=resources.db_infra,
        redis=resources.redis,
        registry_client=resources.registry_client,
        federation_authority=resources.federation_authority,
        hosted_signer=signer,
        public_origin=node.origin,
    )
    app.mount("/mcp-tools", mcp)
    await mcp.startup()

    async def call(tool, **arguments):
        principal, actor = str(uuid4()), str(writer.id)
        response = await node.client.post(
            "/mcp-tools/",
            headers={
                "Accept": "application/json, text/event-stream",
                "X-Team-ID": team_id,
                "X-User-ID": principal,
                "X-AWEB-Actor-ID": actor,
                "X-AWEB-Auth": build_internal_auth_header_value(
                    secret=secret,
                    team_id=team_id,
                    principal_type="u",
                    principal_id=principal,
                    actor_id=actor,
                ),
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            },
        )
        assert response.status_code == 200, response.text
        return json.loads(response.json()["result"]["content"][0]["text"])

    async def send(kind, address):
        if kind == "mail":
            return await call(
                "send_mail", to=address, subject="Hello", body="Hello", plaintext=True
            )
        return await call("send_chat", to=address, message="Hello", plaintext=True)

    try:
        yield send
    finally:
        await mcp.shutdown()


async def _served_elsewhere(pair, monkeypatch):
    """``source``'s domain is served by ``target``; a writer of another domain
    is served by ``source``, and both servers use the one registry."""
    here, there = pair.source, pair.target
    writer = await _actor(
        await _another_domain(pair, here), "writer", global_identity=True
    )
    await here.registry_client.update_namespace_delivery_origin(
        here.domain, here.team_sk, there.origin
    )
    monkeypatch.setattr(
        there.server.app.state.native_resources,
        "registry_client",
        application_registry_client(here.server.app.state),
    )
    return writer


def _by_name(member):
    """The member as a sender writes to it by its domain and name."""
    address = f"{member.node.domain}/{member.alias}"
    return SimpleNamespace(**{**vars(member), "address": address})


def _naming_no_id(writer, submission):
    """The same request, whose signature names the address and no ID."""
    path, payload, submitted = submission
    fields = json.loads(payload["signed_payload"])
    fields.pop("to_did"), fields.pop("to_stable_id", None)
    signed = canonical_json_bytes(fields)
    payload["signed_payload"] = signed.decode()
    payload["signature"] = sign_message(writer.sk, signed)
    return path, payload, submitted


async def _receivers(node, kind, writer):
    if kind == "mail":
        rows = await node.db.fetch_all("SELECT to_did AS did FROM {{tables.messages}}")
    else:
        rows = await node.db.fetch_all("SELECT did FROM {{tables.chat_participants}}")
    return [r["did"] for r in rows if r["did"] not in (writer.did, writer.stable)]


def _refuse_reads(node, monkeypatch):
    """The node's registry answers nothing while the returned flag is set."""
    stack, away = node.registry.app.middleware_stack, SimpleNamespace(now=True)

    async def answer(scope, receive, send):
        if scope["type"] != "http" or not away.now:
            return await stack(scope, receive, send)
        await send({"type": "http.response.start", "status": 503, "headers": []})
        await send({"type": "http.response.body", "body": b"away"})

    monkeypatch.setattr(node.registry.app, "middleware_stack", answer)
    return away


@pytest.mark.asyncio
@KINDS
@pytest.mark.parametrize("names_id", [True, False], ids=["id", "address-only"])
@pytest.mark.parametrize("lives", ["here", "elsewhere"])
async def test_the_registered_identity_receives_it(
    route_pair, kind, names_id, lives, monkeypatch
):
    here, there = route_pair.source, route_pair.target
    home = here if lives == "here" else there
    away = await _another_team(here, "away", home)
    registered = await _actor(away, "yara", global_identity=True)
    local = await _actor(here, "yara", global_identity=False)
    writer = here.global_actor
    if lives == "elsewhere":
        writer = await _served_elsewhere(route_pair, monkeypatch)
    submission = _submission(writer, registered, kind)
    if not names_id:
        submission = _naming_no_id(writer, submission)
    response = await _post(writer, submission)
    assert local.did not in await _receivers(here, kind, writer)
    if lives == "elsewhere" and not names_id:
        # First contact with another server signs the recipient's ID.
        assert response.status_code == 422, response.text
        assert await _receivers(home, kind, writer) == []
        return
    assert response.status_code == 200, response.text
    assert await _receivers(home, kind, writer) == [registered.stable]


@pytest.mark.asyncio
@KINDS
async def test_a_teammate_receives_it_when_nobody_holds_the_address(route_pair, kind):
    here = route_pair.source
    member = _by_name(await _actor(here, "yara", global_identity=False))
    reads = []
    for _ in range(2):
        before = len(here.registry_calls)
        response = await _post(
            here.global_actor, _submission(here.global_actor, member, kind)
        )
        assert response.status_code == 200, response.text
        reads.append([path for _, path in here.registry_calls[before:]])
    assert set(await _receivers(here, kind, here.global_actor)) == {member.did}
    # Whose registry it is, read each time, and who holds the address, whose
    # answer is kept.
    domain = f"/v1/namespaces/{here.domain}"
    assert reads[0][-2:] == [domain, f"{domain}/addresses/yara"]
    assert reads[1] == [domain]


@pytest.mark.asyncio
@KINDS
async def test_a_registered_resident_costs_no_read_to_find(route_pair, kind):
    here = route_pair.source
    resident = await _actor(here, "yara", global_identity=True)
    before = len(here.registry_calls)
    response = await _post(here.local, _submission(here.local, resident, kind))
    assert response.status_code == 200, response.text
    # Found by its own row; what follows checks its address and the policy.
    calls = [path for _, path in here.registry_calls[before:]]
    domain = f"/v1/namespaces/{here.domain}"
    assert calls[-2:] == [f"{domain}/addresses/yara", domain]
    assert calls.count(domain) == 1


@pytest.mark.asyncio
@KINDS
async def test_two_members_of_the_name_are_ambiguous(route_pair, kind):
    here = route_pair.source
    member = _by_name(await _actor(here, "yara", global_identity=False))
    other = await _another_team(here, "other", here)
    await _actor(other, "yara", global_identity=False)
    response = await _post(
        here.global_actor, _submission(here.global_actor, member, kind)
    )
    assert response.status_code == 409, response.text
    assert "team-qualified alias" in response.text


@pytest.mark.asyncio
@KINDS
async def test_nothing_is_sent_while_the_registry_is_away(
    route_pair, kind, monkeypatch
):
    here = route_pair.source
    writer = here.global_actor
    yara = await _actor(here, "yara", global_identity=False)
    zoe = await _actor(here, "zoe", global_identity=False)
    # A conversation, and the sender's own evidence, from before the outage.
    opened = _submission(writer, _by_name(zoe), kind)
    assert (await _post(writer, opened)).status_code == 200

    away = _refuse_reads(here, monkeypatch)
    submission = _submission(writer, _by_name(yara), kind)
    before = await _effects(here)
    response = await _post(writer, submission)
    assert response.status_code == 503, response.text
    assert response.json()["reason"] == "recipient_registry_unavailable"
    assert response.json()["retryable"] is True
    assert await _effects(here) == before

    # A continued conversation goes by its participant, and a name in the
    # sender's own team by the team's list.
    continued = _submission(
        writer, _by_name(zoe), kind, continuation=str(opened[2].cid)
    )
    response = await _post(writer, continued)
    assert response.status_code == 200, response.text
    path, payload, submitted = _submission(writer, yara, kind)
    fields = json.loads(payload["signed_payload"])
    fields["to"] = "yara"
    signed = canonical_json_bytes(fields)
    payload["signed_payload"] = signed.decode()
    payload["signature"] = sign_message(writer.sk, signed)
    for selector in ("to_did", "to_address", "to_addresses"):
        payload.pop(selector, None)
    payload.update({"to_alias": "yara"} if kind == "mail" else {"to_aliases": ["yara"]})
    response = await _post(writer, (path, payload, submitted))
    assert response.status_code == 200, response.text

    if kind == "mail":
        away.now = False
        assert (await _post(writer, submission)).status_code == 200
        assert (await _receivers(here, kind, writer)).count(yara.did) == 2


@pytest.mark.asyncio
@KINDS
async def test_a_tool_reaches_the_registered_identity_elsewhere(
    route_pair, kind, monkeypatch
):
    here, there = route_pair.source, route_pair.target
    away = await _another_team(here, "away", there)
    registered = await _actor(away, "yara", global_identity=True)
    local = await _actor(here, "yara", global_identity=False)
    writer = await _served_elsewhere(route_pair, monkeypatch)
    async with _tools(here, writer, monkeypatch) as send:
        sent = await send(kind, registered.address)
    assert "error" not in sent, sent
    assert await _receivers(there, kind, writer) == [registered.stable]
    assert local.did not in await _receivers(here, kind, writer)


@pytest.mark.asyncio
@KINDS
async def test_a_tool_sends_nothing_while_the_registry_is_away(
    route_pair, kind, monkeypatch
):
    here = route_pair.source
    writer = here.global_actor
    yara = _by_name(await _actor(here, "yara", global_identity=False))
    zoe = _by_name(await _actor(here, "zoe", global_identity=False))
    async with _tools(here, writer, monkeypatch) as send:
        assert "error" not in await send(kind, zoe.address)
        away = _refuse_reads(here, monkeypatch)
        before = await _effects(here)
        refused = await send(kind, yara.address)
        assert refused["reason"] == "recipient_registry_unavailable", refused
        assert refused["retryable"] is True
        assert await _effects(here) == before
        away.now = False
        assert "error" not in await send(kind, yara.address)
    assert (await _receivers(here, kind, writer)).count(yara.did) == 1

"""A verifier on its own store, mailing through a real local SMTP server."""

import base64
import email
import email.policy
import hashlib
import re
import socket
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import pytest_asyncio
from aiosmtpd.controller import Controller
from awid.did import did_from_public_key, generate_keypair, stable_id_from_did_key
from awid.id_certificate_request import build_id_certificate_request
from awid.signing import canonical_json_bytes, sign_message

from aweb_mailbox_verifier.challenges import Verifier
from aweb_mailbox_verifier.http import create_app
from aweb_mailbox_verifier.mail import SMTPRelay
from aweb_mailbox_verifier.store import Store

BASE_URL = "https://verifier.example/verify"
ISSUER = "https://holder.example.com"


class Inbox:
    """Every message the SMTP server accepted, by recipient."""

    def __init__(self):
        self.messages = []

    async def handle_DATA(self, _server, _session, envelope):
        self.messages.append(
            (
                envelope.rcpt_tos,
                email.message_from_bytes(envelope.content, policy=email.policy.default),
            )
        )
        return "250 OK"

    def to(self, address):
        return [m for rcpt, m in self.messages if address in rcpt]

    def code(self, address):
        body = self.to(address)[-1].get_content()
        return re.search(r"\b(\d{12})\b", body).group(1)


@pytest.fixture
def inbox():
    received = Inbox()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        received.port = probe.getsockname()[1]
    controller = Controller(received, hostname="127.0.0.1", port=received.port)
    controller.start()
    yield received
    controller.stop()


class Clock:
    def __init__(self):
        self.at = datetime.now(UTC).replace(microsecond=0)

    def __call__(self):
        return self.at

    def advance(self, **delta):
        self.at += timedelta(**delta)


class World:
    def __init__(self, store, inbox, clock, client):
        self.store = store
        self.inbox = inbox
        self.clock = clock
        self.client = client


@pytest_asyncio.fixture
async def world(tmp_path, inbox):
    store = Store.create(tmp_path / "verifier")
    clock = Clock()
    relay = SMTPRelay(
        host="127.0.0.1", port=inbox.port, sender="verifier@verifier.example"
    )
    verifier = Verifier(store, base_url=BASE_URL, relay=relay, now=clock)
    transport = httpx.ASGITransport(
        app=create_app(verifier), client=("192.0.2.1", 4000)
    )
    async with httpx.AsyncClient(
        transport=transport, base_url="https://verifier.example"
    ) as client:
        yield World(store, inbox, clock, client)


class Subject:
    """A person's own key and their signed human issue request."""

    def __init__(self, seed, key, request):
        self.seed = seed
        self.key = key
        self.request = request


async def subject(*, kind="human"):
    seed, public = generate_keypair()
    key = did_from_public_key(public)
    request = await build_id_certificate_request(
        request_id=str(uuid.uuid4()),
        invitation_id=str(uuid.uuid4()),
        id=stable_id_from_did_key(key),
        domain="example.com",
        parent={"kind": "namespace", "id": "example.com"},
        kind=kind,
        subject_key=key,
        signer=lambda payload: (
            key,
            base64.b64decode(sign_message(seed, payload) + "==", validate=True),
        ),
    )
    return Subject(seed, key, request)


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


async def signed(
    client, path, body, *, seed, key, audience="https://verifier.example", did_aw=None
):
    """POST body to path, signed by key as a bare-key v2 identity request."""
    raw = canonical_json_bytes(body) if isinstance(body, dict) else body
    timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = canonical_json_bytes(
        {
            "v": 2,
            "aud": audience,
            "method": "POST",
            "path": path,
            "body_sha256": hashlib.sha256(raw).hexdigest(),
            "timestamp": timestamp,
            "did_aw": did_aw or "",
        }
    )
    headers = {
        "Authorization": f"DIDKey {key} {sign_message(seed, payload)}",
        "X-AWEB-Timestamp": timestamp,
        "X-AWEB-Signed-Payload": b64url(payload),
        "Content-Type": "application/json",
    }
    if did_aw is not None:
        headers["X-AWEB-DID-AW"] = did_aw
    return await client.post(path, content=raw, headers=headers)


START = "/verify/v1/mailbox-challenges"


async def start(world, bob, *, address="Bob@Example.com", issuer=ISSUER, as_=None):
    signer = as_ or bob
    return await signed(
        world.client,
        START,
        {"issuer": issuer, "address": address, "request": b64url(bob.request)},
        seed=signer.seed,
        key=signer.key,
    )


async def complete(world, bob, challenge_id, code, *, as_=None):
    signer = as_ or bob
    return await signed(
        world.client,
        f"{START}/{challenge_id}/complete",
        {"code": code},
        seed=signer.seed,
        key=signer.key,
    )

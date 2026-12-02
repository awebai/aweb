"""Wakes server using the real guard on the compose network's TLS origin.

The lane's apps are internal destinations as an operator lists them
(AWEB_APP_INTERNAL_ORIGINS with their network): Folio and Tasks, on the
server's own address, which is the network.

The native runner can hold one request's answer: while /barrier/armed names
it ("METHOD /path"), the server handles that request in full, marks
/barrier/held, and sends the answer only once /barrier/release exists. The
runner changes the client's home in that wait, after the server committed.
"""

import asyncio
import ipaddress
import socket
from pathlib import Path

import uvicorn
from aweb.api import create_app
from aweb.app_manifests import ManifestFetcher
from aweb.config import AppInternalOrigins
from aweb_naapp.egress import AddressPolicy, DnsResolver, Egress, InternalDestinations

host = "folio-wakes.test"
address = socket.gethostbyname(host)
internal = AppInternalOrigins(
    origins=frozenset({f"https://{host}:8765", f"https://{host}:8766"}),
    cidr=ipaddress.ip_network(address + "/32"),
)
app = create_app()
app.state.manifest_fetcher = ManifestFetcher(
    egress=Egress(
        addresses=AddressPolicy(internal_destinations=InternalDestinations.ALLOWED),
        resolver=DnsResolver(),
        user_agent="folio-wakes-test/1",
        ca_file="/fixture/tls/ca.pem",
    ),
    internal=internal,
)
BARRIER = Path("/barrier")


class HeldAnswer:
    """Holds the armed request's complete answer until the runner releases it."""

    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        armed = BARRIER / "armed"
        if (
            scope["type"] != "http"
            or not armed.exists()
            or armed.read_text().strip() != f"{scope['method']} {scope['path']}"
        ):
            return await self.inner(scope, receive, send)
        armed.unlink()
        answer = []

        async def keep(message):
            answer.append(message)

        await self.inner(scope, receive, keep)
        (BARRIER / "held").write_text("")
        while not (BARRIER / "release").exists():
            await asyncio.sleep(0.05)
        (BARRIER / "release").unlink()
        (BARRIER / "held").unlink()
        for message in answer:
            await send(message)


uvicorn.run(
    HeldAnswer(app),
    host="0.0.0.0",
    port=38000,
    ssl_keyfile="/fixture/tls/server.key",
    ssl_certfile="/fixture/tls/server.pem",
)

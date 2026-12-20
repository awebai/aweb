"""Wakes server using the real guard on the compose network's TLS origin.

The lane's apps are internal destinations as an operator lists them
(AWEB_APP_INTERNAL_ORIGINS with their network, AWEB_APP_INTERNAL_CIDR), on
the server's own address, which is the network. When the operator lists them
(the native selection, folio-wakes-native.compose.yml) the server fetches
manifests with its own fetcher; otherwise this script gives it the frozen
selection's: the Folio fixture and Tasks, with the fixture CA.

The native runner can hold one request's answer through the barrier
(folio_wakes_barrier.py), in /barrier.
"""

import ipaddress
import os
import socket
from pathlib import Path

import uvicorn
from aweb.api import create_app
from aweb.app_manifests import ManifestFetcher
from aweb.config import AppInternalOrigins
from aweb_naapp.egress import AddressPolicy, DnsResolver, Egress, InternalDestinations
from folio_wakes_barrier import HeldAnswer

host = "folio-wakes.test"
app = create_app()
if not os.environ.get("AWEB_APP_INTERNAL_ORIGINS"):
    address = socket.gethostbyname(host)
    internal = AppInternalOrigins(
        origins=frozenset({f"https://{host}:8765", f"https://{host}:8766"}),
        cidr=ipaddress.ip_network(address + "/32"),
    )
    app.state.manifest_fetcher = ManifestFetcher(
        egress=Egress(
            addresses=AddressPolicy(internal_destinations=InternalDestinations.ALLOWED),
            resolver=DnsResolver(),
            user_agent="folio-wakes-test/1",
            ca_file="/fixture/tls/ca.pem",
        ),
        internal=internal,
    )
uvicorn.run(
    HeldAnswer(app, Path("/barrier")),
    host="0.0.0.0",
    port=38000,
    ssl_keyfile="/fixture/tls/server.key",
    ssl_certfile="/fixture/tls/server.pem",
)

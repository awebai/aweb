"""The DNS of a test: real packets from a zone that the test writes.

A test names what each domain's ``_awid`` look-up does, and a domain that it
does not name has no record. The words are those of
test-vectors/trust/registry-asked-v1.json. Nothing here replaces the code that
looks up or reads a record.
"""

from __future__ import annotations

import socketserver
import threading
from collections.abc import Iterator
from contextlib import contextmanager

import dns.asyncresolver
import dns.flags
import dns.message
import dns.rcode
import dns.rrset

NO_RECORD = {"answer": "none"}
FAILS = {"answer": "fails"}


def names(registry: str | None) -> dict:
    """A record that names ``registry``, or that names none."""
    return {"answer": "record", "registry": registry}


class Zone:
    def __init__(self, controller_did: str):
        # The controller of every record that is made here.
        self.controller_did = controller_did
        self.domains: dict[str, dict] = {}
        # What a domain that is not in ``domains`` answers.
        self.otherwise: dict = NO_RECORD
        # Every domain that was looked up, in order.
        self.asked: list[str] = []

    def _records(self, said: dict) -> list[str]:
        named = said.get("registry")
        record = f"awid=v1; controller={said.get('controller', self.controller_did)};"
        if named is not None:
            record += f" registry={named};"
        return {
            "record": [record],
            # Two records that are equal would be one in DNS.
            "two-records": [record, record + " "],
            "malformed": ["awid=v1; controller=not-a-controller;"],
            "text": [said.get("text", "")],
        }.get(said["answer"], [])

    def answer(self, wire: bytes) -> bytes:
        query = dns.message.from_wire(wire)
        question = query.question[0]
        domain = question.name.to_text().removeprefix("_awid.").removesuffix(".")
        self.asked.append(domain)
        said = self.domains.get(domain, self.otherwise)
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        if said["answer"] == "none":
            response.set_rcode(dns.rcode.NXDOMAIN)
        elif said["answer"] == "fails":
            response.set_rcode(dns.rcode.SERVFAIL)
        for record in self._records(said):
            response.answer.append(
                dns.rrset.from_text(question.name, 0, "IN", "TXT", f'"{record}"')
            )
        return response.to_wire()


@contextmanager
def served(zone: Zone) -> Iterator[Zone]:
    """Every look-up of this process is answered from ``zone``."""

    class Answer(socketserver.BaseRequestHandler):
        def handle(self):
            wire, channel = self.request
            channel.sendto(zone.answer(wire), self.client_address)

    before = dns.asyncresolver.default_resolver
    with socketserver.UDPServer(("127.0.0.1", 0), Answer) as server:
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers = ["127.0.0.1"]
        resolver.port = server.server_address[1]
        resolver.timeout, resolver.lifetime = 1, 2
        dns.asyncresolver.default_resolver = resolver
        try:
            yield zone
        finally:
            dns.asyncresolver.default_resolver = before
            server.shutdown()
            thread.join()

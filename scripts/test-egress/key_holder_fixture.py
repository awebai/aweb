#!/usr/bin/env python3
"""The real key holder's command line, resolving DNS from a test stack's zone.

aweb_fixture.py answers its domains' _awid records from a loopback DNS zone
and points its own services' resolver there. A key holder run beside it is
a separate process: this runs the holder's unchanged main() with the same
resolver, the zone's port taken from AW_COMMAND_DNS_PORT. Without it the
holder resolves as it does in production.
"""

import os

import dns.asyncresolver

from aweb_key_holder.cli import main

if port := os.environ.get("AW_COMMAND_DNS_PORT"):
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers, resolver.port = ["127.0.0.1"], int(port)
    dns.asyncresolver.default_resolver = resolver

main()

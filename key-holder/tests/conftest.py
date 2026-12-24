"""Native holder tests use isolated real AWID, DNS, PostgreSQL and Redis."""

import asyncio
import os
from types import SimpleNamespace
from uuid import uuid4

import dns.asyncresolver
import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import httpx
import pytest
import pytest_asyncio
from approval_service.grading import EnrollmentGrading
from aweb_key_holder.enrollment import Holder
from aweb_key_holder.keys import KeyStore
from awid.registry import RegistryClient
from awid_service.db import AwidDatabaseInfra
from awid_service.main import create_app
from awid_service.testing_templates import fresh_test_database_pool
from policy_inputs import policy_file
from redis.asyncio import Redis

pytest_plugins = ("pgdbm.fixtures.conftest",)


@pytest.fixture
def holder(tmp_path):
    store = KeyStore.create(tmp_path / "private", organisation="example.test")
    policy = policy_file(tmp_path / "human-approval.json", store.descriptor().domain)
    return Holder(
        store,
        human_approval_config=policy,
        registry=None,
        origin="https://holder.example",
        approval_origin="https://approval.example",
        rp_id="approval.example",
        grading=EnrollmentGrading("passkey_only", None),
    )


@pytest_asyncio.fixture
async def native_holder_registry_pool(monkeypatch):
    async with fresh_test_database_pool("holder_registry") as (config, pool):
        monkeypatch.setenv("AWID_DATABASE_URL", config.get_dsn())
        monkeypatch.setenv("AWID_REDIS_URL", os.environ["REDIS_URL"])
        yield pool


@pytest_asyncio.fixture
async def native_holder(tmp_path, native_holder_registry_pool):
    # Each world has its own domain: the registry limits writes by namespace,
    # and the tests share one Redis.
    domain = f"holder-{uuid4().hex[:12]}.example.test"
    store = KeyStore.create(tmp_path / "private", organisation=domain)
    root = store.descriptor()

    class Authority(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, address):
            query = dns.message.from_wire(data)
            answer = dns.message.make_response(query)
            answer.flags |= dns.flags.AA
            if str(query.question[0].name) == f"_awid.{domain}.":
                answer.answer.append(
                    dns.rrset.from_text(
                        f"_awid.{domain}.",
                        0,
                        "IN",
                        "TXT",
                        '"awid=v1; controller=' + root.did_key + ';"',
                    )
                )
            else:
                answer.set_rcode(dns.rcode.NXDOMAIN)
            self.transport.sendto(answer.to_wire(), address)

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        Authority, local_addr=("127.0.0.1", 0)
    )
    previous = dns.asyncresolver.default_resolver
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    resolver.port = transport.get_extra_info("sockname")[1]
    dns.asyncresolver.default_resolver = resolver
    infra = AwidDatabaseInfra(schema="holder_registry")
    try:
        await infra.initialize(
            shared_pool=native_holder_registry_pool, run_migrations=True
        )
        async with Redis.from_url(
            os.environ["REDIS_URL"], decode_responses=True
        ) as redis:
            app = create_app(db_infra=infra, redis=redis)
            app.state.awid_public_origins = ("http://registry.test",)
            async with app.router.lifespan_context(app):
                # Each fixture is an independent client/registry world. Keep
                # one peer for its entire scenario, as the SDK's controller
                # fixture does; never reset, enlarge or exempt its real quota.
                peer_id = uuid4().hex
                peer = "fd00:" + ":".join(peer_id[i : i + 4] for i in range(0, 28, 4))
                registry = RegistryClient(
                    "http://registry.test",
                    transport=httpx.ASGITransport(app=app, client=(peer, 12345)),
                )
                try:
                    policy = policy_file(tmp_path / "human-approval.json", root.domain)
                    holder = Holder(
                        store,
                        registry=registry,
                        human_approval_config=policy,
                        origin="https://holder.example",
                        approval_origin="https://approval.example",
                        rp_id="approval.example",
                        grading=EnrollmentGrading("passkey_only", None),
                    )
                    yield SimpleNamespace(holder=holder, registry=registry, app=app)
                finally:
                    await registry.aclose()
    finally:
        await infra.close()
        dns.asyncresolver.default_resolver = previous
        transport.close()

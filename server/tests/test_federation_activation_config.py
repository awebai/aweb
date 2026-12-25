"""Which registry federation reads a domain at, by the server's settings."""

from __future__ import annotations

import pytest
from awid.federation_errors import FederationAuthorityError
from awid.registry import RegistryDiscovery
from awid_service.testing_dns import FAILS, names

from aweb.config import get_registry_discovery
from aweb.federation.activation import build_federation_authority_activation

OWN = "http://awid:8010"


class _DB:
    def get_manager(self, _name: str = "aweb") -> object:
        return object()


@pytest.fixture
def activation(monkeypatch):
    def build(setting: str | None, app_env: str = "production"):
        monkeypatch.setenv("APP_ENV", app_env)
        monkeypatch.delenv("AWEB_FEDERATION_TEST", raising=False)
        monkeypatch.setenv("AWID_REGISTRY_URL", OWN)
        if setting is None:
            monkeypatch.delenv("AWEB_REGISTRY_DISCOVERY", raising=False)
        else:
            monkeypatch.setenv("AWEB_REGISTRY_DISCOVERY", setting)
        return build_federation_authority_activation(
            _DB(), public_origin="https://aweb.example"
        )

    return build


@pytest.mark.asyncio
async def test_a_closed_world_asks_our_registry_and_looks_nothing_up(zone, activation):
    zone.domains = {"named.example": names("https://other.example")}
    authority = await activation("own")._discover_registry_authority("named.example")
    assert (authority.selection, authority.registry_origin) == ("public_default", OWN)
    assert zone.asked == []


@pytest.mark.asyncio
@pytest.mark.parametrize("setting", [None, "dns"])
async def test_otherwise_the_record_says_and_ours_stands_in(zone, activation, setting):
    zone.domains = {
        "named.example": names("https://other.example"),
        "silent.example": names(None),
        "failing.example": FAILS,
    }
    federation = activation(setting)
    for domain, asked in {
        "named.example": "https://other.example",
        "silent.example": OWN,
        "absent.example": OWN,
    }.items():
        authority = await federation._discover_registry_authority(domain)
        assert authority.registry_origin == asked
    with pytest.raises(FederationAuthorityError) as refused:
        await federation._discover_registry_authority("failing.example")
    assert refused.value.reason == "sender_registry_discovery_failed"


@pytest.mark.asyncio
async def test_our_registry_may_be_private_and_no_other_may(activation):
    class Private:
        async def resolve_all(self, hostname):
            return ("10.0.0.7",)

    resolver = activation(None).resolver
    resolver.host_resolver = Private()
    assert await resolver.registry_addresses(OWN) == ("10.0.0.7",)
    with pytest.raises(FederationAuthorityError) as refused:
        await resolver.registry_addresses("https://other.example")
    assert refused.value.reason == "sender_registry_origin_forbidden"


def test_the_setting_has_two_values_and_dns_is_the_default(monkeypatch):
    monkeypatch.delenv("AWEB_REGISTRY_DISCOVERY", raising=False)
    assert get_registry_discovery() is RegistryDiscovery.DNS
    monkeypatch.setenv("AWEB_REGISTRY_DISCOVERY", "own")
    assert get_registry_discovery() is RegistryDiscovery.OWN
    for value in ("", "DNS", "off", "1"):
        monkeypatch.setenv("AWEB_REGISTRY_DISCOVERY", value)
        with pytest.raises(ValueError, match="AWEB_REGISTRY_DISCOVERY"):
            get_registry_discovery()

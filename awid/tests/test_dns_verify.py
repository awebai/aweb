"""A domain's controller, as its nearest ``_awid`` record names it.

Reading a record has the shared cases of docs/vectors/federation-discovery-v1.json
(test_external_authority.py). These are what verify_domain makes of the answer.
"""

from __future__ import annotations

import pytest

from awid.dns_verify import (
    DnsLookupError,
    DnsVerificationError,
    awid_txt_name,
    awid_txt_value,
    discover_registry_override,
    verify_domain,
)
from awid_service.testing_dns import FAILS, NO_RECORD, names

REGISTRY = "https://registry.example"


@pytest.mark.asyncio
async def test_the_record_names_the_controller_and_the_registry(zone):
    zone.domains = {"acme.com": names(REGISTRY)}
    authority = await verify_domain("Acme.com.")
    assert authority.controller_did == zone.controller_did
    assert authority.dns_name == "_awid.acme.com"
    assert authority.inherited is False
    assert (authority.registry_explicit, authority.registry_url) == (True, REGISTRY)


@pytest.mark.asyncio
async def test_a_record_that_names_no_registry_names_none(zone):
    zone.domains = {"acme.com": names(None)}
    authority = await verify_domain("acme.com")
    assert (authority.registry_explicit, authority.registry_url) == (False, "")


@pytest.mark.asyncio
async def test_the_override_that_naapp_asks_for_is_the_named_registry_alone(zone):
    zone.domains = {"acme.com": names(REGISTRY), "silent.com": names(None)}
    assert await discover_registry_override("pay.acme.com") == REGISTRY
    assert await discover_registry_override("silent.com") is None
    assert await discover_registry_override("absent.com") is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("domain", "asked"),
    [
        ("deep.juan.aweb.ai", ["deep.juan.aweb.ai", "juan.aweb.ai", "aweb.ai"]),
        ("shop.acme.co.uk", ["shop.acme.co.uk", "acme.co.uk"]),
        ("project.github.io", ["project.github.io"]),
        # The public list does not have this suffix: it is one label.
        (
            "a.b.acme.internal",
            ["a.b.acme.internal", "b.acme.internal", "acme.internal"],
        ),
    ],
)
async def test_the_look_up_stops_at_the_registrable_parent(zone, domain, asked):
    with pytest.raises(DnsVerificationError, match="No TXT records found") as absent:
        await verify_domain(domain)
    assert not isinstance(absent.value, DnsLookupError)
    assert zone.asked == asked

    zone.domains = {asked[-1]: names(REGISTRY)}
    authority = await verify_domain(domain)
    assert authority.dns_name == f"_awid.{asked[-1]}"
    assert authority.inherited is (domain != asked[-1])


@pytest.mark.asyncio
async def test_a_failed_look_up_is_not_an_absent_or_an_invalid_record(zone):
    zone.domains = {"pay.acme.com": NO_RECORD, "acme.com": FAILS}
    with pytest.raises(DnsLookupError, match="DNS lookup failed"):
        await verify_domain("pay.acme.com")


@pytest.mark.asyncio
@pytest.mark.parametrize("app_env", ["production", "development", None])
@pytest.mark.parametrize(
    "registry",
    [
        "not-a-url",
        "https://169.254.169.254",
        "http://registry.example",
        "https://user@registry.example",
    ],
)
async def test_a_registry_that_may_not_be_named_invalidates_the_record(
    zone, monkeypatch, app_env, registry
):
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    if app_env is None:
        monkeypatch.delenv("APP_ENV", raising=False)
    else:
        monkeypatch.setenv("APP_ENV", app_env)
    zone.domains = {"acme.com": names(registry)}
    with pytest.raises(DnsVerificationError) as refused:
        await verify_domain("acme.com")
    assert not isinstance(refused.value, DnsLookupError)


@pytest.mark.asyncio
async def test_an_isolated_http_registry_is_named_in_development_alone(
    zone, monkeypatch
):
    zone.domains = {"acme.com": names("http://awid-a:8010")}
    monkeypatch.setenv("APP_ENV", "development")
    assert (await verify_domain("acme.com")).registry_url == "http://awid-a:8010"
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(DnsVerificationError):
        await verify_domain("acme.com")


def test_the_record_that_a_domain_is_told_to_publish():
    did_key = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"
    assert awid_txt_name("Acme.com.") == "_awid.acme.com"
    assert awid_txt_value(did_key) == f"awid=v1; controller={did_key};"
    assert (
        awid_txt_value(did_key, REGISTRY + "/")
        == f"awid=v1; controller={did_key}; registry={REGISTRY};"
    )

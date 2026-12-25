from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

import pytest

from awid.external_authority import DNSLookup, OriginContext, compare_claim_to_evidence
from awid.external_registry import MAX_ANSWER_BYTES, StrictExternalRegistry
from awid.federation_errors import FederationAuthorityError
from awid.identity_log_verify import IdentityCheckpoint


_ROOT = Path(__file__).resolve().parents[2]
_VECTORS = _ROOT / "docs" / "vectors"


def _identity() -> tuple[dict, list[dict]]:
    vector = json.loads((_VECTORS / "identity-log-v1.json").read_text())
    entries = [
        {
            **item["entry_payload"],
            "entry_hash": item["entry_hash"],
            "signature": item["signature_b64"],
        }
        for item in vector["entries"]
    ]
    return vector, entries


class DNS:
    async def lookup_txt(self, name: str) -> DNSLookup:
        assert name == "_awid.alpha.example.com"
        return DNSLookup(
            "record",
            (
                "awid=v1; controller=did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd; registry=https://registry-a.example;",
            ),
        )


class Hosts:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def resolve_all(self, hostname: str) -> tuple[str, ...]:
        self.calls.append(hostname)
        return ("93.184.216.34", "2606:4700:4700::1111")


class HTTP:
    def __init__(self, responses: dict[str, object]) -> None:
        self.responses = responses
        self.paths: list[tuple[str, bool]] = []

    async def get_json(
        self,
        path: str,
        *,
        bypass_cache: bool = False,
        not_found_reason: str = "sender_identity_not_found",
    ):
        self.paths.append((path, bypass_cache))
        value = self.responses[path]
        if isinstance(value, Exception):
            raise value
        return value

    async def aclose(self) -> None:
        return None


def responses(*, include_log: bool = True, degraded: bool = False) -> dict[str, object]:
    vector, entries = _identity()
    mapping = vector["mapping"]
    head = entries[-1]
    escaped_did = mapping["did_aw"].replace(":", "%3A")
    result: dict[str, object] = {
        "/v1/namespaces/alpha.example.com": {
            "domain": "alpha.example.com",
            "controller_did": mapping["initial_did_key"],
        },
        "/v1/namespaces/alpha.example.com/addresses/Alice": {
            "address_id": "addr-alpha-alice",
            "domain": "alpha.example.com",
            "name": "Alice",
            "did_aw": mapping["did_aw"],
            "current_did_key": mapping["rotated_did_key"],
            "delivery": {"origin": "https://aweb-alpha.example"},
        },
        f"/v1/did/{escaped_did}/key": {
            "did_aw": mapping["did_aw"],
            "current_did_key": mapping["rotated_did_key"],
            "log_head": head,
            "status": "OK_DEGRADED" if degraded else "OK_VERIFIED",
        },
    }
    if include_log:
        result[f"/v1/did/{escaped_did}/log"] = entries
    return result


@pytest.mark.asyncio
async def test_fetches_complete_verified_evidence_from_one_strict_origin() -> None:
    hosts = Hosts()
    http = HTTP(responses())
    factory_calls: list[tuple[str, tuple[str, ...], int]] = []

    def factory(origin: str, approved_ips: tuple[str, ...], generation: int):
        factory_calls.append((origin, approved_ips, generation))
        return http

    resolver = StrictExternalRegistry(
        txt_resolver=DNS(),
        host_resolver=hosts,
        http_factory=factory,
        origin_context=OriginContext(),
    )
    evidence = await resolver.fetch_evidence(
        "alpha.example.com/Alice", authority_generation=4
    )
    vector, _ = _identity()
    assert evidence.did_aw == vector["mapping"]["did_aw"]
    assert evidence.current_did_key == vector["mapping"]["rotated_did_key"]
    assert evidence.verified_log.seq == 2
    assert evidence.delivery_origin == "https://aweb-alpha.example"
    assert evidence.registry_origin == "https://registry-a.example"
    assert evidence.authority_statement_digest.startswith("sha256:")
    assert hosts.calls == ["registry-a.example"]
    assert factory_calls == [
        (
            "https://registry-a.example",
            ("93.184.216.34", "2606:4700:4700::1111"),
            4,
        )
    ]
    assert len({path.split("/v1", 1)[0] for path, _ in http.paths}) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case",
    json.loads((_VECTORS / "identity-log-raw-wire-v1.json").read_text())["cases"],
    ids=lambda case: case["name"],
)
async def test_raw_wire_sequence_values_fail_closed_on_the_registry_read(case) -> None:
    resolution = json.loads(case["resolution_json"])
    served = responses(include_log=False)
    address = served["/v1/namespaces/alpha.example.com/addresses/Alice"]
    address["did_aw"] = resolution["did_aw"]
    address["current_did_key"] = resolution["current_did_key"]
    escaped_did = resolution["did_aw"].replace(":", "%3A")
    served[f"/v1/did/{escaped_did}/key"] = resolution
    resolver = StrictExternalRegistry(
        txt_resolver=DNS(),
        host_resolver=Hosts(),
        http_factory=lambda *_: HTTP(served),
        origin_context=OriginContext(),
    )

    with pytest.raises(FederationAuthorityError) as raised:
        await resolver.fetch_evidence("alpha.example.com/Alice", authority_generation=4)

    assert raised.value.reason == "sender_did_log_invalid"


@pytest.mark.asyncio
async def test_response_domains_accept_canonical_equivalents() -> None:
    equivalent = responses()
    equivalent["/v1/namespaces/alpha.example.com"]["domain"] = "Alpha.Example.Com."
    equivalent["/v1/namespaces/alpha.example.com/addresses/Alice"]["domain"] = (
        "ALPHA.EXAMPLE.COM."
    )
    resolver = StrictExternalRegistry(
        txt_resolver=DNS(),
        host_resolver=Hosts(),
        http_factory=lambda *_args: HTTP(equivalent),
    )
    evidence = await resolver.fetch_evidence(
        "ALPHA.EXAMPLE.COM./Alice", authority_generation=5
    )
    assert evidence.canonical_address == "alpha.example.com/Alice"


@pytest.mark.asyncio
async def test_degraded_or_unanchored_head_forces_full_log() -> None:
    http = HTTP(responses(degraded=True))
    resolver = StrictExternalRegistry(
        txt_resolver=DNS(),
        host_resolver=Hosts(),
        http_factory=lambda *_args: http,
    )
    evidence = await resolver.fetch_evidence(
        "alpha.example.com/Alice", authority_generation=5
    )
    assert evidence.verified_log.seq == 2
    assert any(path.endswith("/log") for path, _ in http.paths)


@pytest.mark.asyncio
async def test_checkpoint_must_be_contained_in_full_log() -> None:
    vector, _ = _identity()
    mapping = vector["mapping"]
    checkpoint = IdentityCheckpoint(
        seq=2,
        entry_hash="a" * 64,
        state_hash="b" * 64,
        current_did_key=mapping["rotated_did_key"],
        revision=2,
    )
    resolver = StrictExternalRegistry(
        txt_resolver=DNS(),
        host_resolver=Hosts(),
        http_factory=lambda *_args: HTTP(responses(degraded=True)),
    )
    with pytest.raises(FederationAuthorityError) as raised:
        await resolver.fetch_evidence(
            "alpha.example.com/Alice",
            authority_generation=6,
            checkpoint=checkpoint,
        )
    assert raised.value.reason == "sender_did_log_split_view"


@pytest.mark.asyncio
async def test_namespace_or_address_mismatch_never_falls_back() -> None:
    mismatched = responses()
    mismatched["/v1/namespaces/alpha.example.com"] = {
        "domain": "alpha.example.com",
        "controller_did": "did:key:z6Mkgxj2R3HLtQRpPnvfvpuKEceSqf3tZHBjdmZ3fFz3JHGG",
    }
    resolver = StrictExternalRegistry(
        txt_resolver=DNS(),
        host_resolver=Hosts(),
        http_factory=lambda *_args: HTTP(mismatched),
    )
    with pytest.raises(FederationAuthorityError) as raised:
        await resolver.fetch_evidence("alpha.example.com/Alice", authority_generation=7)
    assert raised.value.reason == "sender_address_did_mismatch"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("delivery", "refused", "refused_when_required"),
    [
        (None, None, "sender_route_missing"),
        ({"origin": None}, None, "sender_route_missing"),
        ({"origin": ""}, None, "sender_route_missing"),
        ({"origin": "  "}, *["sender_registry_protocol_invalid"] * 2),
        ({"origin": 7}, *["sender_registry_protocol_invalid"] * 2),
        (
            {"origin": "https://Aweb.example/"},
            *["sender_registry_protocol_invalid"] * 2,
        ),
    ],
)
async def test_only_an_absent_delivery_origin_is_evidence_without_a_route(
    delivery, refused, refused_when_required
) -> None:
    unrouted = responses()
    path = "/v1/namespaces/alpha.example.com/addresses/Alice"
    unrouted[path] = {**unrouted[path], "delivery": delivery}
    unrouted[path].pop("delivery_origin", None)
    resolver = StrictExternalRegistry(
        txt_resolver=DNS(),
        host_resolver=Hosts(),
        http_factory=lambda *_args: HTTP(unrouted),
    )

    async def fetch(**role):
        return await resolver.fetch_evidence(
            "alpha.example.com/Alice", authority_generation=9, **role
        )

    with pytest.raises(FederationAuthorityError) as raised:
        await fetch()
    assert raised.value.reason == refused_when_required
    if refused is None:
        evidence = await fetch(require_delivery=False)
        assert evidence.delivery_origin == ""
        assert evidence.current_did_key == unrouted[path]["current_did_key"]
        assert evidence.verified_log is not None
    else:
        with pytest.raises(FederationAuthorityError) as raised:
            await fetch(require_delivery=False)
        assert raised.value.reason == refused


@pytest.mark.asyncio
async def test_resolver_chain_has_one_absolute_deadline() -> None:
    class SlowDNS:
        async def lookup_txt(self, _name: str) -> DNSLookup:
            await asyncio.sleep(1)
            return DNSLookup("nxdomain")

    resolver = StrictExternalRegistry(
        txt_resolver=SlowDNS(),
        host_resolver=Hosts(),
        http_factory=lambda *_args: HTTP({}),
        deadline_seconds=0.01,
    )
    with pytest.raises(FederationAuthorityError) as raised:
        await resolver.fetch_evidence("alpha.example.com/Alice", authority_generation=8)
    assert raised.value.reason == "sender_registry_unavailable"


def test_request_claim_comparison_is_not_stored_in_fetched_evidence() -> None:
    evidence = {
        "did_aw": "did:aw:correct",
        "current_did_key": "did:key:correct",
        "delivery_origin": "https://aweb.example",
        "authority_generation": 4,
    }
    with pytest.raises(FederationAuthorityError):
        compare_claim_to_evidence(
            evidence,
            did_aw="did:aw:wrong",
            current_did_key="did:key:correct",
            delivery_origin="https://aweb.example",
        )
    assert (
        compare_claim_to_evidence(
            evidence,
            did_aw="did:aw:correct",
            current_did_key="did:key:correct",
            delivery_origin="https://aweb.example",
        )
        is evidence
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case,accepted",
    [
        ("delegated", True),
        ("exact", True),
        ("inherited_same_key", True),
        ("missing", False),
        ("wrong_parent_key", False),
        ("wrong_child_key", False),
        ("wrong_ancestor", False),
        ("non_ancestor", False),
        ("exact_mismatch", False),
    ],
)
async def test_namespace_delegation_authority(case, accepted):
    vector, _ = _identity()
    parent = vector["mapping"]["initial_did_key"]
    child = vector["mapping"]["rotated_did_key"]
    namespace = {
        "domain": "alpha.example.com",
        "controller_did": child,
        "delegation": {
            "parent_domain": "example.com",
            "parent_controller_key": parent,
            "controller_key": child,
        },
    }
    exact = case in {"exact", "exact_mismatch"}
    if case == "inherited_same_key":
        namespace = {"domain": "alpha.example.com", "controller_did": parent}
    elif case == "missing":
        namespace.pop("delegation")
    elif case == "wrong_parent_key":
        namespace["delegation"]["parent_controller_key"] = child
    elif case == "wrong_child_key":
        namespace["delegation"]["controller_key"] = parent
    elif case in {"wrong_ancestor", "non_ancestor"}:
        namespace["delegation"]["parent_domain"] = (
            "com" if case == "wrong_ancestor" else "other.com"
        )

    class DelegationDNS:
        async def lookup_txt(self, name):
            if name == "_awid.alpha.example.com" and not exact:
                return DNSLookup("nodata")
            assert name == ("_awid.alpha.example.com" if exact else "_awid.example.com")
            key = child if case == "exact" else parent
            return DNSLookup(
                "record",
                (f"awid=v1; controller={key}; registry=https://registry-a.example;",),
            )

    objects = responses()
    objects["/v1/namespaces/alpha.example.com"] = namespace
    http = HTTP(objects)
    resolver = StrictExternalRegistry(
        txt_resolver=DelegationDNS(),
        host_resolver=Hosts(),
        http_factory=lambda *_: http,
    )
    try:
        if not accepted:
            with pytest.raises(FederationAuthorityError) as caught:
                await resolver.fetch_evidence(
                    "alpha.example.com/Alice", authority_generation=1
                )
            assert caught.value.reason == "sender_address_did_mismatch"
            assert [path for path, _ in http.paths] == [
                "/v1/namespaces/alpha.example.com"
            ]
        else:
            evidence = await resolver.fetch_evidence(
                "alpha.example.com/Alice", authority_generation=1
            )
            assert evidence.controller_did == namespace["controller_did"]
            assert evidence.inherited is (not exact)
            assert evidence.did_aw == vector["mapping"]["did_aw"]
    finally:
        await resolver.aclose()


@pytest.mark.asyncio
async def test_an_answer_of_another_registry_is_read_up_to_its_bound() -> None:
    """The bound itself is held by test_pinned_transport_bounds_identity_encoded_json."""
    resolver = StrictExternalRegistry(txt_resolver=DNS(), host_resolver=Hosts())
    client = resolver.http_factory("https://registry-a.example", ("93.184.216.34",), 1)
    try:
        assert client.max_response_bytes == 128 * 1024
    finally:
        await client.aclose()


def test_the_channel_reads_as_much_of_a_log_as_the_server() -> None:
    """Whoever is over the limit hears it at the send, and is not accepted by a
    server whose readers can never check them."""
    source = (
        _ROOT / "packages/channel-core/src/identity/registry_reads.ts"
    ).read_text()
    [channel] = re.findall(
        r"^const OTHERS_LOG_MAX_BYTES = (\d+) \* 1024;$", source, re.M
    )
    assert int(channel) * 1024 == MAX_ANSWER_BYTES

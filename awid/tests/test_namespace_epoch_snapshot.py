"""The typed namespace-only epoch snapshot, read from a real AWID service.

Every case reads POST /v1/id-certificates/status with ids=[] through the SDK's
public transport. Malformed cases rewrite one field of that real answer in
transit, so the decoder sees the served shape with a single defect.
"""

from __future__ import annotations

import json

import httpx
from httpx import ASGITransport
import pytest

from awid.id_certificates import NamespaceEpochsError
from awid.registry import RegistryClient, RegistryError
from awid_service.testing import FIXTURE_CLIENT_SECONDS
from id_tree_support import ORIGIN, did_key
from test_namespace_recovery_delegations import (  # noqa: F401
    DOMAIN,
    PARENT,
    delegation_world,
    recover,
    rotate,
    status,
)


pytestmark = pytest.mark.asyncio


class RewriteStatus(httpx.AsyncBaseTransport):
    """Forward to the real app; apply ``rewrite`` to a 200 status answer."""

    def __init__(self, app, rewrite=None):
        self.inner = ASGITransport(app)
        self.rewrite = rewrite

    async def handle_async_request(self, request):
        response = await self.inner.handle_async_request(request)
        if self.rewrite is None or response.status_code != 200:
            return response
        await response.aread()
        body = json.loads(response.content)
        self.rewrite(body)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(body).encode(),
        )


def sdk(world, rewrite=None):
    return RegistryClient(
        ORIGIN,
        transport=RewriteStatus(world.tree.client.app, rewrite),
        timeout_seconds=FIXTURE_CLIENT_SECONDS,
    )


async def snapshot(world, domain=DOMAIN, rewrite=None):
    return await sdk(world, rewrite).fetch_namespace_epochs(
        domain, registry_origin=ORIGIN
    )


async def test_delegated_child_snapshot_carries_its_open_epoch_and_delegation(
    delegation_world,
):
    world = delegation_world
    served = await world.tree.client.get(f"/v1/namespaces/{DOMAIN}")
    got = await snapshot(world)
    assert got.domain == DOMAIN
    assert [(e.seq, e.did_key, e.retired_at, e.continuity) for e in got.epochs] == [
        (1, did_key("root"), None, "replaced")
    ]
    assert got.open_epoch == got.epochs[-1]
    assert got.delegation == served.json()["delegation"]
    assert got.delegation == {
        "parent_domain": PARENT,
        "parent_controller_key": did_key("depth1"),
        "controller_key": did_key("root"),
    }
    assert got.observed_at.endswith("Z")
    assert 0 <= got.age_seconds() <= 2


async def test_rotated_parent_snapshot_orders_epochs_and_has_no_delegation(
    delegation_world,
):
    world = delegation_world
    assert (await rotate(world)).status_code == 200
    got = await snapshot(world, PARENT)
    assert [(e.seq, e.did_key, e.continuity) for e in got.epochs] == [
        (1, did_key("depth1"), "replaced"),
        (2, did_key("root_rotated"), "rotated"),
    ]
    assert got.epochs[0].retired_at == got.epochs[1].registered_at
    assert got.open_epoch.seq == 2 and got.open_epoch.retired_at is None
    assert got.delegation is None


async def test_withdrawn_delegation_is_typed_unavailable(delegation_world):
    world = delegation_world
    assert (await recover(world)).status_code == 200
    raw = await status(world)
    assert (raw.status_code, raw.json()["detail"]["code"]) == (
        503,
        "evidence_unavailable",
    )
    with pytest.raises(NamespaceEpochsError) as refused:
        await snapshot(world)
    assert refused.value.code == "evidence_unavailable"
    assert isinstance(refused.value.__cause__, RegistryError)


def _set(path, value):
    def rewrite(body):
        target = body
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value

    return rewrite


def _close_open_epoch(body):
    body["namespace"]["epochs"][-1]["retired_at"] = body["observed_at"]


def _reopen_retired_epoch(body):
    body["namespace"]["epochs"][0]["retired_at"] = None


def _drop(path):
    def rewrite(body):
        target = body
        for key in path[:-1]:
            target = target[key]
        del target[path[-1]]

    return rewrite


@pytest.mark.parametrize(
    "rewrite",
    [
        pytest.param(_set(["domain"], "other.example.com"), id="other-domain"),
        pytest.param(_set(["domain"], DOMAIN.upper()), id="noncanonical-domain"),
        pytest.param(_close_open_epoch, id="no-open-epoch"),
        pytest.param(_set(["namespace", "epochs"], []), id="no-epochs"),
        pytest.param(_set(["v"], 2), id="version"),
        pytest.param(_set(["extra"], 1), id="unknown-field"),
        pytest.param(_set(["identities"], [{}]), id="identities-not-empty"),
        pytest.param(_set(["missing"], ["did:aw:x"]), id="missing-not-empty"),
        pytest.param(_set(["namespace", "epochs", 0, "seq"], 2), id="sequence-gap"),
        pytest.param(
            _set(["namespace", "epochs", 0, "continuity"], "reset"), id="continuity"
        ),
        pytest.param(
            _set(["namespace", "epochs", 0, "did_key"], "did:key:bad"), id="key"
        ),
        pytest.param(
            _set(["namespace", "delegation", "controller_key"], 7),
            id="delegation-key",
        ),
        pytest.param(
            _drop(["namespace", "delegation", "parent_domain"]), id="delegation-shape"
        ),
        pytest.param(_set(["observed_at"], "yesterday"), id="observed-at"),
        pytest.param(_set(["namespace", "delegation"], None), id="delegation-null"),
    ],
)
async def test_malformed_child_answer_is_typed_malformed(delegation_world, rewrite):
    with pytest.raises(NamespaceEpochsError) as refused:
        await snapshot(delegation_world, rewrite=rewrite)
    assert refused.value.code == "evidence_malformed"


async def test_two_open_epochs_are_malformed(delegation_world):
    world = delegation_world
    assert (await rotate(world)).status_code == 200
    with pytest.raises(NamespaceEpochsError) as refused:
        await snapshot(world, PARENT, rewrite=_reopen_retired_epoch)
    assert refused.value.code == "evidence_malformed"


async def test_noncanonical_requested_domain_is_refused_before_any_read(
    delegation_world,
):
    with pytest.raises(ValueError):
        await snapshot(delegation_world, DOMAIN + ".")

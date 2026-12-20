"""The protected holder enforces the original lifetime at its effect boundary."""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from aweb_key_holder import admission as admission_module
from aweb_key_holder.admission import Admission
from aweb_key_holder.keys import KeyStore, Refused
from awid.did import did_from_public_key, generate_keypair
from awid.registry import RegistryClient


class RecordingRegistry(RegistryClient):
    def __init__(self):
        super().__init__("https://registry.example")
        self.writes = []
        self.before_dispatch = lambda: None
        self.response = None

    async def _invalidate_controller_request(self, request, registry_origin):
        self.before_dispatch()

    async def _request_json(self, method, path, **kwargs):
        self.writes.append((method, path))
        if self.response is not None:
            await self.response.wait()
        return {}


async def dispatch(worker, operation, params, expires, reload_policy):
    # Exercise the frozen implementation's inline pipe handler for the red run.
    if not hasattr(worker, "dispatch"):
        reload_policy()
        return await worker.call(operation, params)
    return await worker.dispatch(
        {
            "operation": operation,
            "parameters": params,
            "deadline": expires.isoformat(),
        },
        reload_policy,
    )


@pytest.fixture
def worker(tmp_path):
    store = KeyStore.create(tmp_path / "private", organisation="example.test")
    store.create_team_key("main")
    return Admission(
        store,
        RecordingRegistry(),
        team="main",
        service="https://service.example/api",
        holder="holder",
    )


async def certificate(worker, expires):
    _, public = generate_keypair()
    return await dispatch(
        worker,
        "certificate_issue",
        {"member_did_key": did_from_public_key(public), "alias": "agent"},
        expires,
        lambda: None,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "operation", ["certificate_issue", "certificate_register", "certificate_revoke"]
)
async def test_policy_reload_cannot_extend_the_request(worker, monkeypatch, operation):
    now = datetime.now(UTC)
    expires = now + timedelta(seconds=30)
    monkeypatch.setattr(admission_module, "utc_now", lambda: now, raising=False)
    _, public = generate_keypair()
    if operation == "certificate_issue":
        params = {"member_did_key": did_from_public_key(public), "alias": "agent"}
    else:
        header = (await certificate(worker, expires))["encoded_certificate"]
        field = (
            "encoded_certificate"
            if operation == "certificate_register"
            else "certificate"
        )
        params = {field: header}
    signatures_before = len(worker.store.audit())

    def reload_policy():
        nonlocal now
        now = expires

    try:
        await dispatch(worker, operation, params, expires, reload_policy)
    except Refused as error:
        assert error.code == "request_expired"
    else:
        pytest.fail(
            f"{operation} completed after expiry: "
            f"{len(worker.store.audit()) - signatures_before} new signature(s), "
            f"{len(worker.registry.writes)} registry write(s)"
        )
    assert len(worker.store.audit()) == signatures_before
    assert worker.registry.writes == []


@pytest.mark.asyncio
async def test_registry_dispatch_rechecks_after_signing(worker, monkeypatch):
    now = datetime.now(UTC)
    expires = now + timedelta(seconds=30)
    monkeypatch.setattr(admission_module, "utc_now", lambda: now, raising=False)
    header = (await certificate(worker, expires))["encoded_certificate"]

    def finish_after_expiry():
        nonlocal now
        now = expires

    worker.registry.before_dispatch = finish_after_expiry
    with pytest.raises(Refused, match="request_expired"):
        await dispatch(
            worker,
            "certificate_register",
            {"encoded_certificate": header},
            expires,
            lambda: None,
        )
    assert worker.registry.writes == []


@pytest.mark.asyncio
async def test_registry_wait_uses_remaining_time(worker):
    header = (await certificate(worker, datetime.now(UTC) + timedelta(seconds=30)))[
        "encoded_certificate"
    ]
    worker.registry.response = asyncio.Event()
    expires = datetime.now(UTC) + timedelta(seconds=0.1)
    with pytest.raises(Refused, match="request_expired"):
        await asyncio.wait_for(
            dispatch(
                worker,
                "certificate_register",
                {"encoded_certificate": header},
                expires,
                lambda: None,
            ),
            timeout=1,
        )
    assert len(worker.registry.writes) == 1

"""What a host's install policy asks of the network is read before the
transaction (``app.state.install_authority_evidence``): real TLS, routes and
PostgreSQL."""

from __future__ import annotations

import pytest
import test_install_policy_origin as origin_fixture
import test_installation_http as http_fixture
from aweb.service_errors import ServiceError

db = http_fixture.db
origin = http_fixture.origin
host = origin_fixture.host
pytestmark = pytest.mark.asyncio


class TooOld(ServiceError):
    status_code = 503

    def __init__(self) -> None:
        super().__init__({"code": "evidence_too_old"})


class Evidence:
    def __init__(self, subject, action, number: int, old: bool = False) -> None:
        self.subject, self.action, self.number, self.old = subject, action, number, old
        self.asked = 0

    def require_current(self) -> None:
        self.asked += 1
        if self.old:
            raise TooOld


@pytest.fixture
def reads(host, db):
    """The host reads its evidence; its policies take it, and permit for it."""
    read: list[Evidence] = []
    used: list[tuple[str, Evidence]] = []

    async def hook(subject, *, action):
        # No connection is out while the host asks the network.
        assert db._pool.get_size() == db._pool.get_idle_size()
        read.append(Evidence(subject, action, len(read)))
        return read[-1]

    async def admission(tx, subject, *, action, app_id, unverified_origin, evidence):
        used.append(("admission", evidence))
        return evidence.subject == subject and evidence.action == action

    async def policy(tx, subject, *, action, app_id, evidence, verified_origin=None):
        used.append(("policy", evidence))
        return evidence.subject == subject and evidence.action == action

    state = host.app.state
    state.install_authority_evidence = hook
    state.install_admission_policy, state.install_admin_policy = admission, policy
    host.read, host.used = read, used
    return host


async def _requested(host, origin) -> str:
    payload = http_fixture.confirmation(origin)
    payload["requested_scopes"] = payload.pop("granted_scopes")
    created = await http_fixture.post(host.client, payload, "requests")
    assert created.status_code == 201, created.text
    return created.json()["request_id"]


async def test_each_phase_of_every_act_has_evidence_of_its_own(reads, db, origin):
    post, client = http_fixture.post, reads.client

    async def acts(body, path, *phases: str, **query) -> None:
        reads.read.clear(), reads.used.clear()
        answered = await post(client, body, path)
        assert answered.status_code < 300, answered.text
        assert [phase for phase, _ in reads.used] == list(phases)
        assert [one.number for _, one in reads.used] == list(range(len(phases)))
        # Last before the commit the age of the one that carried the write is asked.
        assert [one.asked for one in reads.read] == [0] * (len(phases) - 1) + [1]

    payload = http_fixture.confirmation(origin)
    await acts(payload, "install", "admission", "policy")
    # This one needs no verification again; it is asked who may all the same.
    reads.read.clear(), reads.used.clear()
    answered = await post(client, {"expected_generation": 1}, "fixture/reverify")
    assert answered.json()["detail"]["code"] == "verification_not_pending"
    assert reads.used == [("policy", reads.read[0])]
    await acts({"expected_generation": 1}, "fixture/uninstall", "policy")
    request = await _requested(reads, origin)
    await acts(
        {"granted_scopes": ["fixture:read"], "expected_generation": 2},
        f"requests/{request}/approve",
        "admission",
        "policy",
    )
    request = await _requested(reads, origin)
    await acts({}, f"requests/{request}/decline", "policy")

    reads.read.clear(), reads.used.clear()
    path = f"/api/v1/apps/requests?team_id={http_fixture.TEAM}"
    for query, asked in (("&mine=true", 0), ("&mine=false", 1)):
        listed = await client.get(path + query, headers=http_fixture.headers())
        assert listed.status_code == 200 and len(reads.used) == asked, listed.text


async def test_evidence_too_old_at_the_commit_writes_nothing(reads, db, origin):
    hook = reads.app.state.install_authority_evidence

    async def old(subject, *, action):
        evidence = await hook(subject, action=action)
        evidence.old = True
        return evidence

    reads.app.state.install_authority_evidence = old
    answered = await http_fixture.post(reads.client, http_fixture.confirmation(origin))
    assert answered.status_code == 503, answered.text
    assert answered.json()["detail"]["code"] == "evidence_too_old"
    assert await http_fixture.store_fixture.current(db) is None
    assert await origin_fixture.successes(db) == 0


@pytest.mark.parametrize(
    "raised, code",
    [(TooOld(), "evidence_too_old"), (OSError("x"), "install_policy_unavailable")],
)
async def test_a_hook_that_raises_never_permits(reads, db, origin, raised, code):
    async def away(subject, *, action):
        raise raised

    reads.app.state.install_authority_evidence = away
    answered = await http_fixture.post(reads.client, http_fixture.confirmation(origin))
    assert answered.status_code == 503, answered.text
    assert answered.json()["detail"]["code"] == code
    assert not reads.used and not origin.tls.seen
    assert await http_fixture.store_fixture.current(db) is None

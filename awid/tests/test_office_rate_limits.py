"""A company's people and agents share one address and are not refused."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from uuid import uuid4

import pytest
import pytest_asyncio
from awid import ratelimit
from awid.ratelimit import (
    MemoryFixedWindowRateLimiter,
    NoOpRateLimiter,
    parse_rate_limits,
)
from awid_service.config import get_settings

from test_certificate_lifecycle import _register_cert, _setup_team
from test_main import _new_registration

DOMAIN = "office.example.com"
PEOPLE = 50
TEAM = f"/v1/namespaces/{DOMAIN}/teams/crew"
DID = "did:aw:2CiZ8hVPKtgCWtU3c1ugQtkuSyyR"

# What one person's client asks in a minute in which they add a machine, join a
# team, start an agent and exchange mail with no evidence yet held. The Go
# client's registry_reads_test.go counts the start, adding a machine and
# joining a team on the real stack, and fails when one asks more. The
# rest are not held to these numbers: the export and `who` before a start
# and two members' first messages are what that test logged on
# 9 December 2026.
READS = Counter(
    {
        ("POST", "/v1/id-certificates/status"): 7,
        ("GET", f"{TEAM}/certificates/{{}}/status"): 10,
        ("GET", f"{TEAM}/certificates/{{}}"): 5,
        ("GET", f"{TEAM}/certificates"): 1,
        ("GET", TEAM): 3,
        ("GET", f"{TEAM}/server"): 2,
        ("GET", f"{TEAM}/revocations"): 2,
        ("GET", f"/v1/did/{DID}/key"): 3,
    }
)


def _own_servers() -> str:
    """What an install on somebody's own servers sets."""
    path = Path(__file__).parents[2] / "server/docker-compose.own.yml"
    (value,) = re.findall(
        r"^ +AWID_RATE_LIMITS: \$\{AWID_RATE_LIMITS:-(.+)\}$", path.read_text(), re.M
    )
    return value


async def _a_minute_at_the_office(client, team) -> Counter:
    """Fifty people's minute, from one address; how often each was refused."""
    refused: Counter = Counter()
    for person in range(PEOPLE):
        _, registration = _new_registration()
        answers = {"register": await client.post("/v1/did", json=registration)}
        for (method, path), times in READS.items():
            for time in range(times):
                answers[f"{method} {path} {time}"] = await client.request(
                    method,
                    path.format(uuid4()),
                    json={"ids": [DID]} if method == "POST" else None,
                )
        await _register_cert(client, *team, DOMAIN, "crew", f"agent-{person}")
        for name, answer in answers.items():
            assert answer.status_code < 500, (name, answer.text)
            if answer.status_code == 429:
                refused[name.rsplit(" ", 1)[0]] += 1
    return refused


@pytest_asyncio.fixture
async def office(client, controller_identity, monkeypatch):
    """The registry, its crew team, and its own limiter at one moment."""
    app = client._transport.app
    app.state.rate_limiter = NoOpRateLimiter()
    team = await _setup_team(client, *controller_identity, DOMAIN, "crew")
    monkeypatch.setattr(ratelimit.time, "time", lambda: 1800000000.0)
    monkeypatch.setattr(app.state, "rate_limiter", MemoryFixedWindowRateLimiter())
    return client, app, team


@pytest.mark.asyncio
async def test_fifty_people_behind_one_address_are_not_refused_a_read(office):
    client, _, team = office
    # Nothing is set. Only registering an identity, a write, is refused.
    refused = await _a_minute_at_the_office(client, team)
    assert refused == {"register": PEOPLE - 10}

    # The same address is still limited.
    for _ in range(600):
        answer = await client.get(f"/v1/did/{DID}/key")
    assert answer.status_code == 429, answer.text
    assert answer.headers["X-RateLimit-Limit"] == "600"


@pytest.mark.asyncio
async def test_an_own_servers_install_also_lets_fifty_people_register(office):
    client, app, team = office
    app.state.rate_limits = parse_rate_limits(_own_servers())
    assert app.state.rate_limits == {"did_register": 200}
    assert await _a_minute_at_the_office(client, team) == {}


@pytest.mark.asyncio
async def test_a_dozen_agents_behind_one_address_look_up_each_other(office):
    client, _, _ = office
    # Each reads the address and the log of each of the others.
    for _ in range(12 * 11):
        for path, unknown in (
            (f"/v1/namespaces/{DOMAIN}/addresses/dev-1", 404),
            (f"/v1/did/{DID}/log", 200),
        ):
            answer = await client.get(path)
            assert answer.status_code == unknown, (path, answer.text)


@pytest.mark.parametrize(
    "value, named",
    [
        ("did_keys=5", "did_keys"),
        ("did_key=5,did_key=6", "twice"),
        ("did_key=0", "at least 1"),
        ("did_key=-1", "at least 1"),
        ("did_key=\u00b2", "at least 1"),
        ("did_key", "at least 1"),
    ],
)
def test_a_mistaken_limit_stops_startup(monkeypatch, value, named):
    monkeypatch.setenv("AWID_DATABASE_URL", "postgresql://localhost/unused")
    monkeypatch.setenv("AWID_RATE_LIMITS", value)
    with pytest.raises(ValueError, match=named):
        get_settings()


def test_settings_hold_the_limits_set_and_none_by_default(monkeypatch):
    monkeypatch.setenv("AWID_DATABASE_URL", "postgresql://localhost/unused")
    monkeypatch.delenv("AWID_RATE_LIMITS", raising=False)
    assert get_settings().rate_limits == {}
    monkeypatch.setenv("AWID_RATE_LIMITS", " did_key = 5 , team_get=7,")
    assert get_settings().rate_limits == {"did_key": 5, "team_get": 7}

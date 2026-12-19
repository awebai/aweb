"""The SDK reads signed team key act timestamps as the shared vectors record.

test-vectors/trust/team-key-act-timestamp-v1.json is the released
SIGNED_TEAM_KEY_ACT profile that every verifier of a team key act reads the
same, the Go client included (cli/go/aweb/awid/team_key_act_timestamp_test.go).
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest
from awid.utc_timestamps import ZonedTimestampProfile, parse_zoned_timestamp

_VECTORS = json.loads(
    (
        Path(__file__).resolve().parents[2]
        / "test-vectors/trust/team-key-act-timestamp-v1.json"
    ).read_text()
)


def _microseconds(delta) -> int:
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def test_the_vectors_are_the_signed_team_key_act_profile():
    assert _VECTORS["schema"] == "aweb.trust.team-key-act-timestamp.v1"
    names = [vector["name"] for vector in _VECTORS["vectors"]]
    assert len(names) == len(set(names))
    assert {vector["valid"] for vector in _VECTORS["vectors"]} == {True, False}


@pytest.mark.parametrize(
    "vector", _VECTORS["vectors"], ids=lambda vector: vector["name"]
)
def test_signed_team_key_act_timestamp_matches_the_shared_vector(vector):
    profile = ZonedTimestampProfile.SIGNED_TEAM_KEY_ACT
    if not vector["valid"]:
        with pytest.raises(ValueError):
            parse_zoned_timestamp(vector["timestamp"], profile=profile)
        return
    parsed = parse_zoned_timestamp(vector["timestamp"], profile=profile)
    offset = _microseconds(parsed.utcoffset())
    local = _microseconds(parsed.replace(tzinfo=None) - datetime(1970, 1, 1))
    assert str(offset) == vector["offset_us"]
    assert str(local - offset) == vector["instant_us"]

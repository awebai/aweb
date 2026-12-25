"""The field that opens the thread of an automation's run to a team."""

import json
from pathlib import Path

import pytest

from aweb.messaging.thread_readers import body_says_readers, thread_readers

_VECTOR = (
    Path(__file__).resolve().parents[2] / "docs" / "vectors" / "thread-readers-v1.json"
)


def test_service_reads_the_public_vector():
    messages = json.loads(_VECTOR.read_text())["messages"]
    assert any(mail["readers"] for mail in messages)
    for mail in messages:
        readers = thread_readers(json.loads(mail["signed_payload"]))
        assert readers == mail["readers"], mail["name"]
        says = readers is not None and body_says_readers(readers, mail["body"])
        assert says is mail["agrees_with_body"], mail["name"]


# cli/go/aweb/awid/thread_readers_test.go holds the same list.
@pytest.mark.parametrize(
    "team",
    [
        "product:acme.com\n",
        "product\n:acme.com",
        "our product:acme.com",
        "product:acme.com.",
        "product:acme..com",
        "-product:acme.com",
        ":acme.com",
        "product:",
        "product:acme.com:x",
    ],
)
def test_the_field_names_a_team_and_nothing_else(team):
    field = {"automation": "nightly", "team": team}
    assert thread_readers({"thread_readers": field}) is None


def test_the_line_is_the_whole_last_line():
    readers = {"automation": "nightly", "team": "product:acme.com"}
    line = "Your team product:acme.com can read this thread."
    assert body_says_readers(readers, line)
    assert not body_says_readers(readers, f"Not so: {line}")

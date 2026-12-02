#!/usr/bin/env python3
"""Validate the B10 continuation's public result and print its public projection.

Usage: b10_continuation_receipt.py RESULT_FILE SOURCE_SHA AWEB_SHA256

RESULT_FILE is the b10-continuation.json the CSR requester published.
SOURCE_SHA is the commit the CLI image's aweb was built from, and AWEB_SHA256
is that aweb binary's digest measured independently from the image. On success
it prints one line of JSON holding only the listed public fields; on failure it
names the failing field, never the input, and exits nonzero. The default-world
launcher and a B7 run both call it, so the two read the result the same way.
"""

import json, re, sys

path, source, digest = sys.argv[1:4]


def fail(message):
    raise SystemExit("B10 result: " + message)


def field(obj, name, kind):
    if not isinstance(obj, dict) or not isinstance(obj.get(name), kind):
        fail("missing or malformed field " + name)
    return obj[name]


try:
    with open(path) as f:
        text = f.read()
    result, end = json.JSONDecoder().raw_decode(text)
except (OSError, ValueError):
    fail("not one readable JSON document")
if text[end:].strip():
    fail("trailing input after the result")
person, machine, seat = (field(result, n, str) for n in ("person", "machine", "seat"))
domain, registry = field(result, "domain", str), field(result, "registry", str)
if not (
    person.startswith("did:aw:")
    and machine.startswith("did:aw:")
    and seat.startswith("did:key:")
):
    fail("person, machine or seat is not the expected kind of ID")
public = dict(
    person=person, domain=domain, registry=registry, machine=machine, seat=seat
)
expected = dict(
    machine_who=[(person, "human"), (machine, "agent")],
    seat_who=[(person, "human"), (machine, "agent"), (seat, "agent")],
)
for name, links in expected.items():
    who = field(result, name, dict)
    if field(who, "identity_valid", bool) is not True:
        fail(name + ".identity_valid is not true")
    checks = dict(
        outcome="nearest_human",
        human_id=person,
        reason="verified",
        kind="agent",
        id=links[-1][0],
        domain=domain,
    )
    for key, value in checks.items():
        if field(who, key, str) != value:
            fail(name + "." + key + " is not the expected value")
    chain = field(who, "chain", list)
    if [(field(link, "id", str), field(link, "kind", str)) for link in chain] != links:
        fail(name + ".chain is not the expected links")
    public[name] = dict(
        checks, identity_valid=True, chain=[dict(id=i, kind=k) for i, k in links]
    )
aweb = field(result, "aweb", dict)
if field(field(aweb, "version", dict), "commit", str) != source:
    fail("aweb.version.commit is not the source commit")
if not re.fullmatch(r"[0-9a-f]{64}", digest) or field(aweb, "sha256", str) != digest:
    fail("aweb.sha256 is not the image's aweb")
public["aweb"] = dict(commit=source, sha256=digest)
print(json.dumps(public, separators=(",", ":"), sort_keys=True))

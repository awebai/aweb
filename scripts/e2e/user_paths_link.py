#!/usr/bin/env python3
"""The ID-link journey on the link entry's stack (aweb-adyx.16.5.1/.18.1),
run in the lane's `cli` container through the built aweb.

The attended sheet: a person at the client container's terminal makes their
self-held ID with the attended person steps through registration
(LINK_PERSON_STEPS), then proposes it to the dashboard account they are
signed in to (LINK_STEP). They paste the link code their own browser issued,
see the service, account and address, confirm, and their key signs one v2
identity request to the code's service. The service records a candidate,
which only the issuing browser confirms (Pilot's exchange r2/r2.1). No
harness answers these prompts: every step is the person's own.

The stack's one service origin is the code's service, the native POST target
and the signed audience. Before anyone attends, and before any prompt,
origin_faults checks it from
this container: its TLS chain verifies against the container's own trust
store, and an unsigned link is refused exactly. The namespace's _awid record
needs no check of its own: the world's team create succeeds only once this
container's resolver serves it (user_paths_aweb.once_served).

After each attended stage the readback reads the link service's own rows for
the person (READS) and judges them: linked nowhere before, the proposal of
this person's key to the issuing account, the confirmed link to that same
account, and no membership change.

Nothing here takes, prints or keeps a passphrase, a link code or a session
credential.

Usage: user_paths_link.py check-origin ORIGIN OUTPUT
"""

import http.client
import json
import os
import secrets
from pathlib import Path
import ssl
import sys
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import user_paths_aweb as lane  # noqa: E402

# The person steps the link needs: the person prepared, certified by the
# namespace root and registered at the stack's registry. Membership and the
# machine are not part of this journey.
LINK_PERSON_STEPS = lane.PERSON_STEPS[
    : [step["name"] for step in lane.PERSON_STEPS].index(
        "person imports and registers their certificate"
    )
    + 1
]

LINK_STEP = dict(
    name="person proposes their ID to the dashboard account",
    actor="person",
    attended=True,
    argv=["id", "human", "link", *lane._AS_PERSON, "--json"],
    # The account, address and service come from the person's own code, so
    # the sheet shows the confirmation by its fixed text.
    sees=[
        "Paste the link code from the dashboard: ",
        "Propose {person} for account ",
        "You then confirm it in that dashboard; a link grants no team access. [y/N] ",
    ],
    signs=dict(operation="link to account"),
    output="idLinkOutput",
    # The whole answer is public and pending_faults judges all of it.
    keep=dict(
        link_status="status",
        link_service="service",
        link_account="account",
        link_address="address",
        link_person="did_aw",
    ),
)

# The service's exact answer to a link request it cannot authenticate.
UNSIGNED_STATUS = 401
UNSIGNED_BODY = {"code": "request_unauthenticated"}


def pending_faults(stdout, origin, person, account):
    """What is wrong with the attended link step's stdout as its pending
    proposal of person to account at origin. account is the one the service's
    challenge row names (READS["challenge"]); the address is the dashboard
    session's, which only the code carries, so it must be present."""
    try:
        answer = json.loads(stdout)
    except ValueError:
        return [f"not a JSON answer: {stdout!r}"]
    expected = dict(status="pending", service=origin, account=account, did_aw=person)
    if not isinstance(answer, dict):
        return [f"not a JSON object: {stdout!r}"]
    faults = [
        f"{name} is {answer.get(name)!r}, not {value!r}"
        for name, value in expected.items()
        if answer.get(name) != value
    ]
    if not isinstance(answer.get("address"), str) or not answer["address"]:
        faults.append(f"address is {answer.get('address')!r}, not the session's")
    if set(answer) != set(expected) | {"address"}:
        faults.append(
            f"fields {sorted(answer)}, not {sorted(set(expected) | {'address'})}"
        )
    return faults


# The link service's own database (`link`), read back after each phase for
# that phase's person (aweb-cloud 6a7bdda1, migration 007_people.sql): one
# row each, named columns only. challenge_hash is the code's fingerprint and
# candidate_chain is bulky; neither is ever read.
READS = dict(
    linked="SELECT count(*)::text AS linked FROM aweb_cloud.people WHERE did_aw = $1",
    # Every team membership row of the person, by ID or key: linking must
    # write none (the service's test_linking_adds_no_membership).
    membership=(
        "SELECT coalesce(json_agg(json_build_array(team_id, did_key, did_aw,"
        " agent_type, deleted_at) ORDER BY team_id, did_key), '[]')::text"
        " AS membership FROM aweb.agents WHERE did_aw = $1 OR did_key = $2"
    ),
    assignments=(
        "SELECT count(*)::text AS assignments FROM aweb_cloud.operation_assignments"
    ),
    challenge=(
        "SELECT account_id::text, candidate_did_key, arrived_at::text,"
        " decided_at::text FROM aweb_cloud.id_link_challenges"
        " WHERE candidate_did_aw = $1 ORDER BY created_at DESC LIMIT 1"
    ),
    person=(
        "SELECT account_id::text, did_aw, issuer_domain, linked_at::text"
        " FROM aweb_cloud.people WHERE did_aw = $1"
    ),
)


def unlinked_state(read, person, person_key):
    """What a link must leave alone, read through read(sql, *args): whether
    the person is linked, their membership rows and the assignments count."""
    return dict(
        linked=read(READS["linked"], person)["linked"],
        membership=read(READS["membership"], person, person_key)["membership"],
        assignments=read(READS["assignments"])["assignments"],
    )


def before_faults(before):
    """Before the link step the person is linked to no account."""
    if before["linked"] != "0":
        return [f"the person is already linked: {before['linked']} people rows"]
    return []


def arrival_faults(challenge, account, person_key):
    """After the native 202: the newest challenge naming the person arrived,
    signed by the person's own key, for the account that issued the code,
    and is undecided."""
    if challenge is None:
        return ["no challenge names the person"]
    faults = []
    if challenge["account_id"] != account:
        faults.append(
            f"the challenge is account {challenge['account_id']!r}, not {account!r}"
        )
    if challenge["candidate_did_key"] != person_key:
        faults.append(
            f"the candidate key is {challenge['candidate_did_key']!r}, not {person_key!r}"
        )
    if challenge["arrived_at"] is None:
        faults.append("the challenge has no arrival")
    if challenge["decided_at"] is not None:
        faults.append(f"the challenge was decided at {challenge['decided_at']}")
    return faults


def confirmed_faults(challenge, linked, before, after, person, account):
    """After the browser's confirmation: the challenge is decided, and it and
    the people row both name account, the one the person proposed to (the
    link step's answer and its arrival); the people row is the person's, and
    their membership and the assignments are what they were before."""
    if challenge is None or challenge["decided_at"] is None:
        return ["the challenge is not decided"]
    if linked is None:
        return ["no people row links the person"]
    faults = []
    if challenge["account_id"] != account:
        faults.append(
            f"the decided challenge is account {challenge['account_id']!r}, not {account!r}"
        )
    if linked["account_id"] != account:
        faults.append(f"linked to {linked['account_id']!r}, not {account!r}")
    if linked["did_aw"] != person:
        faults.append(f"the people row is {linked['did_aw']!r}, not {person!r}")
    for name in ("membership", "assignments"):
        if after[name] != before[name]:
            faults.append(f"{name} changed: {before[name]} -> {after[name]}")
    return faults


BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def ready_faults(read):
    """Before anyone attends: every link read runs once, through read, for a
    fresh ID nobody has linked, with the attended path's parameters, and
    answers as an unlinked ID must. A read that raises propagates: the
    caller records it, so a statement that does not fit the service's schema
    is found here and not in the attended run."""
    probe = "did:aw:" + "".join(secrets.choice(BASE58) for _ in range(28))
    probe_key = "did:key:z6Mk" + "".join(secrets.choice(BASE58) for _ in range(44))
    state = unlinked_state(read, probe, probe_key)
    challenge = read(READS["challenge"], probe)
    person = read(READS["person"], probe)
    faults = before_faults(state)
    if state["membership"] != "[]":
        faults.append(f"membership: {state['membership']!r}, not [] for an unlinked ID")
    if not str(state["assignments"]).isdigit():
        faults.append(f"assignments: {state['assignments']!r}, not a count")
    if challenge is not None:
        faults.append(f"challenge: {challenge!r} for an unlinked ID")
    if person is not None:
        faults.append(f"person: {person!r} for an unlinked ID")
    return faults


def system_store_only(env):
    """The check proves the container's own trust store, so no variable may
    point Python's TLS at another one."""
    for name in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
        if name in env:
            raise SystemExit(
                f"{name} is set: the origin check reads only the system trust store"
            )


def request(origin, method, path, context, body=None, headers=None):
    """One https request to origin. The host name is resolved by the system
    resolver, which asks the stack's DNS for link.localhost as the native
    client's Go resolver does; curl would instead take any *.localhost name
    to its own loopback. -> status, headers (lower-case names), body."""
    parsed = urllib.parse.urlsplit(origin)
    connection = http.client.HTTPSConnection(
        parsed.hostname, parsed.port or 443, context=context, timeout=20
    )
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        answer = response.read()
        return (
            response.status,
            {name.lower(): value for name, value in response.getheaders()},
            answer,
        )
    finally:
        connection.close()


def origin_faults(origin, context=None):
    """What is wrong with origin as the link's service, seen from here: its
    TLS chain must verify with context, by default the system trust store,
    and an unsigned POST /auth/id-link must be refused exactly, with no-store."""
    context = context or ssl.create_default_context()
    try:
        status, headers, body = request(
            origin,
            "POST",
            "/auth/id-link",
            context,
            body=b"{}",
            headers={"Content-Type": "application/json"},
        )
    except (OSError, http.client.HTTPException) as error:
        return [f"TLS or reachability: {origin}: {error}"]
    faults = []
    if status != UNSIGNED_STATUS:
        faults.append(f"unsigned link answered {status}, not {UNSIGNED_STATUS}")
    try:
        if json.loads(body) != UNSIGNED_BODY:
            faults.append(f"unsigned link body {body!r}, not {UNSIGNED_BODY}")
    except ValueError:
        faults.append(f"unsigned link body {body!r} is not JSON")
    if headers.get("cache-control") != "no-store":
        faults.append(
            f"unsigned link Cache-Control {headers.get('cache-control')!r}, not no-store"
        )
    return faults


def main(argv):
    if len(argv) != 3 or argv[0] != "check-origin":
        raise SystemExit(__doc__.split("Usage: ")[1])
    origin, output = argv[1], Path(argv[2])
    system_store_only(os.environ)
    faults = origin_faults(origin)
    output.write_text(json.dumps(dict(origin=origin, faults=faults), indent=2) + "\n")
    return 1 if faults else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

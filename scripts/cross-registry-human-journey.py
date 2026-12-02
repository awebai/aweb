"""Real aw + Secret Service + terminal journey, inside the CLI container."""

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

import pexpect
import yaml

ROOT = Path("/work")
# The registered person the CSR producer makes: its domain and the registry
# that domain's _awid record names. They default to this journey's own world;
# a run binds them to its own isolated coordinates.
PERSON_DOMAIN = os.environ.get("JOURNEY_PERSON_DOMAIN", "alpha.example.com")
PERSON_REGISTRY = os.environ.get("JOURNEY_PERSON_REGISTRY", "http://awid-a:8010")
# Synthetic fixture input, typed into /dev/tty. Never argv or environment.
PASSPHRASE = "disposable journey human passphrase"

# Literal dashboard templates: awebai/ac main 9e2057596,
# AgentAdoption.tsx:119,141; HumanIdentityControllerRecovery.tsx:79,91,92.
DASHBOARD_COMMANDS = {
    "adoption_request": "aw id parent request --domain <domain> --parent <parent-id> --invitation-id <invitation> --out request.json",
    "adoption_import": "aw id parent import response.json --domain <domain>",
    "recovery_invite": 'aw id child invite --as-root --domain <domain> --kind human --recipient "My human ID"',
    "recovery_receive": "aw id child receive human-recovery-request.json --as-root --domain <domain>",
    "recovery_approve": "aw id child approve <request-id> --as-root --domain <domain> --out resp.json",
}


def dashboard_command(name, values, **kwargs):
    rendered = DASHBOARD_COMMANDS[name]
    for key, value in values.items():
        rendered = rendered.replace("<" + key + ">", value)
    assert "<" not in rendered, "dashboard_template_not_expanded"
    argv = shlex.split(rendered)
    assert argv.pop(0) == "aw"
    result = command(argv, json_output=False, **kwargs)
    if result is not None:
        # command() has asserted the actual subprocess exit was zero.
        with (ROOT / "dashboard-commands.jsonl").open("a") as stream:
            stream.write(json.dumps(dict(name=name, command=rendered, exit=0)) + "\n")
        print("PASS: literal dashboard " + name + ": " + rendered, flush=True)
    return result


def barrier(name):
    (ROOT / (name + "-request")).touch()
    deadline = time.monotonic() + 120
    while not (ROOT / (name + "-complete")).exists():
        if time.monotonic() >= deadline:
            raise AssertionError("fixture service barrier timed out: " + name)
        time.sleep(0.1)


def command(
    args,
    *,
    program="aw",
    cwd="alice",
    fail_registration=False,
    json_output=True,
    confirmation=None,
    fingerprint=None,
    refusal=None,
    shown_request=None,
    refusal_exit=None,
):
    child = pexpect.spawn(
        program, args, cwd=str(ROOT / cwd), encoding="utf-8", timeout=120, echo=False
    )
    transcript = []
    prompts = 0
    confirmations = 0
    while True:
        found = child.expect(
            [
                r"Choose a passphrase[^\r\n]*: ",
                r"Type the passphrase again: ",
                r"Passphrase for that human key: ",
                r"Fingerprint ([0-9a-f-]+)\. Does it match what [^\r\n]*\? \[y/N\] ",
                pexpect.EOF,
            ]
        )
        transcript.append(child.before)
        if found == 4:
            break
        if found == 3:
            assert confirmation in ("y", "n") and child.match.group(1) == fingerprint
            if shown_request is not None:
                # The exact retained request is the one shown before the
                # question, on its Request line, and no key was unlocked first.
                shown = re.findall(
                    r"^Request: +(\S+) \(", "".join(transcript), re.MULTILINE
                )
                assert shown == [shown_request] and prompts == 0, shown
            confirmations += 1
            child.sendline(confirmation)
            continue
        if shown_request is not None:
            # A person's approval answers one prompt only: the existing key's
            # unlock, once, after a yes. Any other prompt fails unanswered.
            if not (
                found == 2
                and confirmation == "y"
                and confirmations == 1
                and prompts == 0
            ):
                child.close(force=True)
                raise AssertionError(
                    "unexpected passphrase prompt in an approval: " + str(child.after)
                )
        prompts += 1
        if fail_registration and found == 2:
            # Issuer status was obtained before this prompt. Stop the real
            # service before releasing the signature, not on a guessed timer.
            barrier("stop-awid")
        child.sendline(PASSPHRASE)
    child.close()
    text = "".join(transcript)
    if confirmation is not None:
        assert confirmations == 1, text
    if confirmation == "n":
        assert child.exitstatus != 0 and "human_approval_required" in text, text
        if refusal_exit is not None:
            assert child.exitstatus == refusal_exit and prompts == 0, (
                child.exitstatus,
                prompts,
                text,
            )
        return None
    if fail_registration:
        assert child.exitstatus != 0, text
        assert "register the certificate" in text, text
        return None
    if refusal is not None:
        assert child.exitstatus != 0 and refusal in text and prompts == 0, text
        return text, prompts
    assert child.exitstatus == 0, text
    if not json_output:
        return text, prompts
    match = re.search(r"[\[{]", text)
    assert match is not None, text
    start = match.start()
    return json.loads(text[start:]), prompts


def wait_file(name):
    path = ROOT / "csr" / name
    deadline = time.monotonic() + 180
    while not path.exists():
        if time.monotonic() >= deadline:
            raise AssertionError("CSR transport timed out: " + name)
        time.sleep(0.1)
    return path


def publish_csr(name, text):
    path = ROOT / "csr" / name
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(text)
    temporary.replace(path)


def prepare_local_human():
    """The CSR journey's first step also tests Secret Service without a registry."""
    human, prompts = command(
        ["id", "human", "init", "--domain", PERSON_DOMAIN, "--json"]
    )
    assert human["status"] == "prepared" and prompts == 2, human
    return human


def csr_requester():
    """Separate CLI container, HOME and D-Bus keyring; public files transport."""
    human = prepare_local_human()
    (human_home,) = (Path.home() / ".awid/humans" / PERSON_DOMAIN).glob("*")
    record = yaml.safe_load((human_home / "identity.yaml").read_text())
    assert record["state"] == "prepared" and not (human_home / "id-chain.json").exists()
    publish_csr("prepared.json", json.dumps(human))
    invitation = json.loads(wait_file("invitation.json").read_text())
    text, prompts = command(
        [
            "id",
            "parent",
            "request",
            "--invitation-id",
            invitation["invitation_id"],
            "--human-domain",
            PERSON_DOMAIN,
            "--root-parent",
            "--human",
            human["id"],
            "--out",
            "/work/csr/request.json",
        ],
        json_output=False,
    )
    assert prompts == 1, text
    (fingerprint,) = re.findall(r"different trusted channel: ([0-9a-f-]+)", text)
    # The driver conveys the requester's displayed fingerprint independently
    # of the CSR file, and compares it with the issuer's displayed value.
    publish_csr("fingerprint.txt", fingerprint)
    wait_file("response-ready")
    imported, prompts = command(
        [
            "id",
            "parent",
            "import",
            "/work/csr/response.json",
            "--human",
            human["id"],
            "--human-domain",
            PERSON_DOMAIN,
            "--json",
        ]
    )
    assert imported["registration"] == "registered" and prompts == 1, imported
    record = yaml.safe_load((human_home / "identity.yaml").read_text())
    assert record["state"] == "registered", record
    (outgoing,) = (human_home / "requests").glob("*.json")
    request = json.loads(outgoing.read_text())
    assert request["state"] == "imported" and request["registration"] == "registered", (
        request
    )
    assert request["invitation_id"] == invitation["invitation_id"]
    assert (
        json.loads(request["request"])["request"]["invitation_id"]
        == invitation["invitation_id"]
    )
    assert request["response"] == (ROOT / "csr/response.json").read_text()
    publish_csr(
        "complete.json",
        json.dumps(public_case(human_home, record, kind="human", human=human["id"])),
    )
    print(
        "PASS: CSR requester prepare, export and root-issued import register the same invitation",
        flush=True,
    )
    if os.environ.get("AWEB_B10_CONTINUATION") == "1":
        b10_continuation(human["id"], human_home, record)


def b10_homes(temporary):
    """The machine and seat homes the continuation has aweb create. A run that
    keeps them for later steps names both; it owns their removal. Only when
    neither variable is present are they container-local temporaries.

    Named homes are checked before anything is created, by the rules aweb's
    home selection applies when each home is first used: a clean absolute
    path, no symbolic link in it, an existing parent directory, a definite
    absence at the path (no entry, not even a dangling link, and no other
    lookup error), and two distinct paths. A run names them on case-sensitive
    storage that does not alias distinct names."""
    names = ("JOURNEY_B10_MACHINE_HOME", "JOURNEY_B10_SEAT_HOME")
    present = [n for n in names if n in os.environ]
    if not present:
        return temporary / "machine", temporary / "seat"
    values = [os.environ.get(n, "") for n in names]
    assert len(present) == 2 and all(values), (
        "JOURNEY_B10_MACHINE_HOME and JOURNEY_B10_SEAT_HOME are both set, and nonempty"
    )
    for value in values:
        parent = os.path.dirname(value)
        assert os.path.isabs(value) and os.path.normpath(value) == value, (
            "a B10 home must be a clean absolute path: " + value
        )
        assert os.path.isdir(parent) and os.path.realpath(parent) == parent, (
            "a B10 home's parent must be an existing directory with no link in its path: "
            + value
        )
        # Only a definite absence is fresh: an existing entry, even a
        # dangling link, and any other lookup error refuse, as aweb's resolver
        # treats them.
        try:
            os.lstat(value)
        except FileNotFoundError:
            pass
        except OSError as error:
            raise AssertionError(
                "a B10 home's path cannot be checked: "
                + value
                + ": "
                + str(error.strerror)
            )
        else:
            raise AssertionError("a B10 home must not exist yet: " + value)
    # Distinct clean, link-free paths are distinct destinations on the
    # case-sensitive, non-aliasing storage a run provides for them.
    assert values[0] != values[1], "the machine and seat homes differ"
    return Path(values[0]), Path(values[1])


def b10_continuation(person, human_home, record):
    """B10 in this requester's own HOME, UID and Secret Service session: the
    person the CSR producer registered signs a registered machine through the
    native aweb client, and the machine signs a local seat
    (docs/design/aweb-cli.md:600-642). Machine and seat homes are created by
    aweb, in container-local directories or at the fresh paths a run names
    (b10_homes); only public IDs, results and the binary's digest are written
    to /work."""
    import hashlib
    import tempfile

    # The produced person must verify now, at the real registry and DNS, before
    # anything relies on it: the import's registered flag is not a read-back.
    with tempfile.TemporaryDirectory(prefix="b10-person-case-") as case_dir:
        case_file = Path(case_dir) / "person.json"
        case_file.write_text(
            json.dumps([public_case(human_home, record, kind="human", human=person)])
        )
        subprocess.run(["id-tree-verifier", "verify-file", str(case_file)], check=True)
    print("PASS: the produced person verifies as human at the registry", flush=True)

    homes = Path(tempfile.mkdtemp(prefix="b10-homes-"))
    machine_home, seat_home = b10_homes(homes)
    out = Path(tempfile.mkdtemp(prefix="b10-exchange-"))
    person_flags = ["--human", person, "--human-domain", PERSON_DOMAIN]

    def native(args, **kwargs):
        return command(args, program="aweb", cwd=str(homes), **kwargs)

    machine, _ = native(
        [
            "--identity-home",
            str(machine_home),
            "id",
            "create",
            "--no-address",
            "--registry",
            PERSON_REGISTRY,
            "--json",
        ]
    )
    machine_id = machine["did_aw"]
    native(
        [
            "id",
            "child",
            "invite",
            *person_flags,
            "--kind",
            "agent",
            "--recipient",
            "synthetic registered machine",
            "--json",
        ],
        refusal="--subject-id is required",
    )
    native(
        [
            "--identity-home",
            str(machine_home),
            "id",
            "child",
            "invite",
            *person_flags,
            "--kind",
            "agent",
            "--subject-id",
            machine_id,
            "--recipient",
            "r",
            "--json",
        ],
        refusal="--human conflicts with --identity-home",
    )
    invitation, prompts = native(
        [
            "id",
            "child",
            "invite",
            *person_flags,
            "--kind",
            "agent",
            "--subject-id",
            machine_id,
            "--recipient",
            "synthetic registered machine",
            "--json",
        ]
    )
    assert prompts == 0, invitation
    requested, _ = native(
        [
            "--identity-home",
            str(machine_home),
            "id",
            "parent",
            "request",
            "--invitation-id",
            invitation["invitation_id"],
            "--parent",
            person,
            "--domain",
            PERSON_DOMAIN,
            "--out",
            str(out / "machine-request.json"),
            "--json",
        ]
    )
    received, _ = native(
        [
            "id",
            "child",
            "receive",
            str(out / "machine-request.json"),
            *person_flags,
            "--json",
        ]
    )
    assert received["fingerprint"] == requested["fingerprint"], (received, requested)
    approve = [
        "id",
        "child",
        "approve",
        requested["request_id"],
        *person_flags,
        "--out",
        str(out / "machine-response.json"),
    ]
    # A decline signs nothing: the person's issuance log is unchanged.
    issuance = human_home / "id-issuance"
    before = {p.name: p.read_bytes() for p in issuance.glob("*.json")}
    native(
        approve,
        json_output=False,
        confirmation="n",
        fingerprint=requested["fingerprint"],
        shown_request=requested["request_id"],
        refusal_exit=2,
    )
    assert not (out / "machine-response.json").exists()
    assert {p.name: p.read_bytes() for p in issuance.glob("*.json")} == before
    pending, _ = native(
        ["id", "child", "show", requested["request_id"], *person_flags, "--json"]
    )
    assert pending["state"] == "pending" and not pending.get("certificate_id"), pending
    _, prompts = native(
        approve,
        json_output=False,
        confirmation="y",
        fingerprint=requested["fingerprint"],
        shown_request=requested["request_id"],
    )
    assert prompts == 1, prompts
    assert len(list(issuance.glob("*.json"))) == len(before) + 1
    imported, _ = native(
        [
            "--identity-home",
            str(machine_home),
            "id",
            "parent",
            "import",
            str(out / "machine-response.json"),
            "--domain",
            PERSON_DOMAIN,
            "--registry",
            PERSON_REGISTRY,
            "--json",
        ]
    )
    assert imported["registration"] == "registered" and imported["id"] == machine_id, (
        imported
    )
    machine_who = assert_who(
        str(homes),
        person,
        [dict(id=person, kind="human"), dict(id=machine_id, kind="agent")],
        program="aweb",
        prefix=("--identity-home", str(machine_home)),
        domain=PERSON_DOMAIN,
    )
    print(
        "PASS: the produced person signs a registered machine through native aweb",
        flush=True,
    )

    seat, _ = native(
        ["--identity-home", str(seat_home), "id", "create", "--local", "--json"]
    )
    seat_invitation, _ = native(
        [
            "--identity-home",
            str(machine_home),
            "id",
            "child",
            "invite",
            "--kind",
            "agent",
            "--recipient",
            "synthetic local seat",
            "--json",
        ]
    )
    seat_requested, _ = native(
        [
            "--identity-home",
            str(seat_home),
            "id",
            "parent",
            "request",
            "--invitation-id",
            seat_invitation["invitation_id"],
            "--parent",
            machine_id,
            "--domain",
            PERSON_DOMAIN,
            "--out",
            str(out / "seat-request.json"),
            "--json",
        ]
    )
    native(
        [
            "--identity-home",
            str(machine_home),
            "id",
            "child",
            "receive",
            str(out / "seat-request.json"),
            "--json",
        ]
    )
    native(
        [
            "--identity-home",
            str(machine_home),
            "id",
            "child",
            "approve",
            seat_requested["request_id"],
            "--out",
            str(out / "seat-response.json"),
        ],
        json_output=False,
    )
    native(
        [
            "--identity-home",
            str(seat_home),
            "id",
            "parent",
            "import",
            str(out / "seat-response.json"),
            "--domain",
            PERSON_DOMAIN,
            "--registry",
            PERSON_REGISTRY,
            "--json",
        ]
    )
    seat_who = assert_who(
        str(homes),
        person,
        [
            dict(id=person, kind="human"),
            dict(id=machine_id, kind="agent"),
            dict(id=seat["did_key"], kind="agent"),
        ],
        program="aweb",
        prefix=("--identity-home", str(seat_home)),
        domain=PERSON_DOMAIN,
    )
    print(
        "PASS: the machine signs a native local seat whose nearest human is the person",
        flush=True,
    )

    binary = Path(subprocess.check_output(["which", "aweb"], text=True).strip())
    version, _ = native(["version", "--json"])
    publish_csr(
        "b10-continuation.json",
        json.dumps(
            dict(
                person=person,
                domain=PERSON_DOMAIN,
                registry=PERSON_REGISTRY,
                machine=machine_id,
                seat=seat["did_key"],
                machine_who=machine_who,
                seat_who=seat_who,
                aweb=dict(
                    version=version,
                    sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                ),
            )
        ),
    )


def csr_root():
    prepared = json.loads(wait_file("prepared.json").read_text())
    # Prepare-only really made no registry identity, before invitation/export.
    import urllib.error
    import urllib.request

    try:
        urllib.request.urlopen(
            PERSON_REGISTRY + "/v1/did/" + prepared["id"] + "/key", timeout=5
        )
    except urllib.error.HTTPError as exc:
        assert exc.code == 404, exc
    else:
        raise AssertionError("prepare-only human already registered")
    root = ["--as-root", "--domain", PERSON_DOMAIN]
    text, prompts = dashboard_command("recovery_invite", {"domain": PERSON_DOMAIN})
    assert prompts == 0
    (invitation_id,) = re.findall(r"Invitation: +([0-9a-f-]+)", text)
    invitation = dict(
        invitation_id=invitation_id,
        domain=PERSON_DOMAIN,
        parent=dict(kind="namespace", id=PERSON_DOMAIN),
        kind="human",
    )
    publish_csr("invitation.json", json.dumps(invitation))
    request = json.loads(wait_file("request.json").read_text())
    fingerprint = wait_file("fingerprint.txt").read_text()
    request_id = request["request"]["request_id"]
    (ROOT / "alice/human-recovery-request.json").write_bytes(
        wait_file("request.json").read_bytes()
    )
    text, prompts = dashboard_command("recovery_receive", {"domain": PERSON_DOMAIN})
    assert prompts == 0 and fingerprint in text and "pending" in text, text
    issuance = Path.home() / ".awid/controllers" / (PERSON_DOMAIN + ".id-issuance")
    before = {p.name: p.read_bytes() for p in issuance.glob("*.json")}
    approve = {"domain": PERSON_DOMAIN, "request-id": request_id}
    dashboard_command(
        "recovery_approve", approve, confirmation="n", fingerprint=fingerprint
    )
    assert not (ROOT / "csr/response.json").exists()
    assert {p.name: p.read_bytes() for p in issuance.glob("*.json")} == before
    pending, _ = command(["id", "child", "show", request_id, *root, "--json"])
    assert pending["state"] == "pending" and not pending.get("certificate_id"), pending
    assert pending["invitation_void"] is False, pending
    print(
        "PASS: declined CSR fingerprint approval signs nothing and leaves the request pending",
        flush=True,
    )
    dashboard_command(
        "recovery_approve", approve, confirmation="y", fingerprint=fingerprint
    )
    publish_csr("response.json", (ROOT / "alice/resp.json").read_text())
    after = {p.name: p.read_bytes() for p in issuance.glob("*.json")}
    assert len(after) == len(before) + 1
    publish_csr("response-ready", "")
    print(
        "PASS: root CSR approval accepts the matching fingerprint through a real PTY",
        flush=True,
    )
    return json.loads(wait_file("complete.json").read_text())


def public_case(home, record, *, kind, human=""):
    return dict(
        Home=str(home),
        ID=record["stable_id"],
        DIDKey=record["did_key"],
        Domain=record["domain"],
        Outcome="nearest_human" if human else "no_human",
        HumanID=human,
        Kind=kind,
        Bundle=json.loads((home / "id-chain.json").read_text()),
    )


def assert_who(cwd, human, links, *, program="aw", prefix=(), domain=None):
    result, prompts = command([*prefix, "who", "--json"], program=program, cwd=cwd)
    assert prompts == 0 and result["identity_valid"] is True, result
    assert result["outcome"] == ("nearest_human" if human else "no_human"), result
    assert result["human_id"] == (human or None) and result["reason"] == "verified", (
        result
    )
    assert result["kind"] == "agent" and result["id"] == links[-1]["id"], result
    assert result["chain"] == links, result
    if domain is not None:
        assert result["domain"] == domain, result
    return result


def local_child_resign(human, parent):
    """A real local identity and file exchange; no generated test certificate."""
    domain = "alpha.example.com"
    child_dir = ROOT / "local-child"
    child_dir.mkdir()
    command(
        [
            "id",
            "team",
            "create",
            "--name",
            "journey-local",
            "--namespace",
            domain,
            "--registry",
            "http://awid-a:8010",
            "--json",
        ],
        cwd="fresh",
    )
    invite, _ = command(
        [
            "id",
            "team",
            "invite",
            "--team",
            "journey-local",
            "--namespace",
            domain,
            "--member-local",
            "--json",
        ],
        cwd="fresh",
    )
    assert invite["for_human"] == human, invite
    home = child_dir / ".aw"
    command(
        [
            "--identity-home",
            str(home),
            "id",
            "team",
            "accept-invite",
            invite["token"],
            "--name",
            "local-child",
            "--local",
            "--json",
        ],
        cwd="local-child",
    )
    record = yaml.safe_load((home / "identity.yaml").read_text())
    child_id = record["did"]
    assert child_id.startswith("did:key:") and not record.get("stable_id"), record
    unchanged = {
        name: (home / name).read_bytes() for name in ("identity.yaml", "signing.key")
    }
    links = [
        dict(id=human, kind="human"),
        dict(id=parent["did_aw"], kind="agent"),
        dict(id=child_id, kind="agent"),
    ]
    assert_who("local-child", human, links)
    invitations = list((ROOT / "fresh/.aw/invitations").glob("*.json"))
    issued = [json.loads(p.read_text()) for p in invitations]
    (spawn,) = [
        inv
        for inv in issued
        if inv.get("purpose") == "agent spawn"
        and json.loads(inv["request"]["request"])["request"]["id"] == child_id
    ]
    assert spawn["parent"] == dict(kind="identity", id=parent["did_aw"]), spawn
    print(
        "PASS: invite-created local child immediately shows its issuer and the issuer's human",
        flush=True,
    )
    old_bundle = (home / "id-chain.json").read_bytes()
    old_leaf = json.loads(old_bundle)["certificates"][-1]
    parent_home = ROOT / "fresh/.aw"
    issuer_entries = list((parent_home / "id-issuance").glob("*.json"))
    (entry,) = [
        p for p in issuer_entries if json.loads(p.read_text())["signed"] == old_leaf
    ]
    old_certificate_id = json.loads(entry.read_text())["certificate_id"]
    old_entry = entry.read_bytes()
    old_parent = yaml.safe_load((parent_home / "identity.yaml").read_text())
    rotated, prompts = command(["id", "rotate-key", "--json"], cwd="fresh")
    current_parent = yaml.safe_load((parent_home / "identity.yaml").read_text())
    assert prompts == 0 and rotated["status"] == "rotated", rotated
    assert current_parent["stable_id"] == old_parent["stable_id"] == parent["did_aw"]
    assert current_parent["did"] != old_parent["did"]
    assert (
        rotated["old_did"] == old_parent["did"]
        and rotated["new_did"] == current_parent["did"]
    )
    assert entry.read_bytes() == old_entry
    stale, _ = command(["who", "--json"], cwd="local-child")
    assert stale["id"] == child_id and stale["reason"] == "stale_issuer_key", stale
    assert stale["outcome"] == "unknown" and stale["identity_valid"] is False, stale
    assert stale["human_id"] is None and "chain" not in stale, stale
    print(
        "PASS: local child loses ancestry after its registered parent's key rotation",
        flush=True,
    )

    request_file = str(ROOT / "local-resign-request.json")
    response_file = str(ROOT / "local-resign-response.json")
    command(
        ["id", "parent", "request", "--resign", "--out", request_file],
        cwd="local-child",
        json_output=False,
    )
    request = json.loads(Path(request_file).read_text())["request"]
    assert request["operation"] == "resign" and request["invitation_id"] is None, (
        request
    )
    assert (
        request["old_certificate"] == old_leaf
        and request["id"] == request["subject_key"] == child_id
    ), request
    assert (
        request["parent"] == dict(kind="identity", id=parent["did_aw"])
        and request["domain"] == domain
    ), request
    # Simulate lost provenance, using the genuine signed request. Restore the
    # actual issuance record before the positive; never invent a signer record.
    withheld = entry.with_suffix(".withheld")
    entry.rename(withheld)
    before = {
        p.name: p.read_bytes() for p in (parent_home / "id-issuance").glob("*.json")
    }
    try:
        command(
            ["id", "child", "receive", request_file, "--json"],
            cwd="fresh",
            refusal="issuance_not_recorded",
        )
        assert {
            p.name: p.read_bytes() for p in (parent_home / "id-issuance").glob("*.json")
        } == before
        assert (home / "id-chain.json").read_bytes() == old_bundle and not Path(
            response_file
        ).exists()
    finally:
        withheld.rename(entry)
    assert entry.read_bytes() == old_entry
    print(
        "PASS: missing issuance provenance refuses re-sign before signing", flush=True
    )
    received, _ = command(
        ["id", "child", "receive", request_file, "--json"], cwd="fresh"
    )
    assert received["operation"] == "resign" and received["state"] == "pending", (
        received
    )
    assert received["old_certificate_id"] == old_certificate_id, received
    pending, _ = command(["id", "child", "pending", "--json"], cwd="fresh")
    assert any(
        r["request_id"] == request["request_id"] and r["operation"] == "resign"
        for r in pending
    ), pending
    shown, _ = command(
        ["id", "child", "show", request["request_id"], "--json"], cwd="fresh"
    )
    assert (
        shown["old_certificate_id"] == old_certificate_id
        and shown["state"] == "pending"
    ), shown
    _, prompts = command(
        ["id", "child", "approve", request["request_id"], "--out", response_file],
        cwd="fresh",
        json_output=False,
    )
    assert prompts == 0
    imported, _ = command(
        ["id", "parent", "import", response_file, "--json"], cwd="local-child"
    )
    assert imported["id"] == child_id and imported["registration"] == "", imported
    for name, data in unchanged.items():
        assert (home / name).read_bytes() == data
    new_leaf = json.loads((home / "id-chain.json").read_text())["certificates"][-1]
    for field in ("id", "domain", "parent", "kind"):
        assert new_leaf["certificate"][field] == old_leaf["certificate"][field]
    assert old_leaf["certificate"]["issuer_key"] == old_parent["did"]
    assert new_leaf["certificate"]["issuer_key"] == current_parent["did"]
    assert_who("local-child", human, links)
    record.update(stable_id=child_id, did_key=child_id, domain=domain)
    print(
        "PASS: local re-sign import preserves ID/key and restores aw who under the parent's new key",
        flush=True,
    )
    return public_case(home, record, kind="agent", human=human)


def assert_unenrolled(cwd, expected_id):
    """A global ID registered at AWID without an ID certificate: unknown, never a guess."""
    result, prompts = command(["who", "--json"], cwd=cwd)
    assert prompts == 0 and result["id"] == expected_id, result
    assert (
        result["outcome"] == "unknown" and result["reason"] == "unregistered_identity"
    ), result
    for field in ("human_id", "identity_valid", "kind"):
        assert field in result and result[field] is None, result
    assert "chain" not in result, result


def unenrolled_creations(team_dir, human):
    """Creation commands that issue no ID certificate report exactly that."""
    domain = "alpha.example.com"
    (ROOT / "plain").mkdir()
    plain, prompts = command(
        ["id", "create", "--name", "plain", "--domain", domain, "--json"], cwd="plain"
    )
    assert prompts == 0 and plain["did_aw"].startswith("did:aw:"), plain
    assert plain["registry_status"] == "registered", plain
    assert not (ROOT / "plain/.aw/id-chain.json").exists()
    assert_unenrolled("plain", plain["did_aw"])
    print(
        "PASS: plain global id create is an unenrolled ID that aw who reports as unregistered_identity",
        flush=True,
    )

    # A human-backed inviter defaults to that human. The same chainless
    # joiner must be refused before it can receive membership or parentage.
    before = {
        name: (ROOT / "plain/.aw" / name).read_bytes()
        for name in ("identity.yaml", "signing.key")
    }
    invite, _ = command(
        [
            "id",
            "team",
            "invite",
            "--team",
            "journey-local",
            "--namespace",
            domain,
            "--member-global",
            "--json",
        ],
        cwd=team_dir,
    )
    assert invite["for_human"] == human, invite
    command(
        [
            "id",
            "team",
            "accept-invite",
            invite["token"],
            "--name",
            "plain",
            "--global",
            "--no-address",
            "--json",
        ],
        cwd="plain",
        refusal="human_required",
    )
    assert {name: (ROOT / "plain/.aw" / name).read_bytes() for name in before} == before
    assert not (ROOT / "plain/.aw/id-chain.json").exists()
    assert not (ROOT / "plain/.aw/teams.yaml").exists()
    print(
        "PASS: a human-conditioned invite refuses the chainless joiner without changing its identity or granting membership",
        flush=True,
    )

    # The step's positive claim is membership without ID-tree enrollment.
    # The fixture host holds the team key; its proven chainless identity sets
    # no default human condition. Use that real invite, without --parent.
    invite, _ = command(
        [
            "id",
            "team",
            "invite",
            "--team",
            "journey-local",
            "--namespace",
            domain,
            "--member-global",
            "--json",
        ],
        cwd="plain",
    )
    assert invite["for_human"] is None, invite
    command(
        [
            "id",
            "team",
            "accept-invite",
            invite["token"],
            "--name",
            "plain",
            "--global",
            "--no-address",
            "--json",
        ],
        cwd="plain",
    )
    assert {name: (ROOT / "plain/.aw" / name).read_bytes() for name in before} == before
    assert not (ROOT / "plain/.aw/id-chain.json").exists()
    assert_unenrolled("plain", plain["did_aw"])
    print(
        "PASS: accept-invite --global keeps an unenrolled ID unenrolled, not attributed to its inviter",
        flush=True,
    )

    # An already-attributed global identity retains its complete original chain.
    home = ROOT / "alice/.aw"
    before = {
        name: (home / name).read_bytes()
        for name in ("identity.yaml", "signing.key", "id-chain.json")
    }
    invite, _ = command(
        [
            "id",
            "team",
            "invite",
            "--team",
            "journey-local",
            "--namespace",
            domain,
            "--member-global",
            "--json",
        ],
        cwd=team_dir,
    )
    assert invite["for_human"] == human, invite
    command(
        [
            "id",
            "team",
            "accept-invite",
            invite["token"],
            "--name",
            "alice",
            "--global",
            "--no-address",
            "--json",
        ],
        cwd="alice",
    )
    assert {name: (home / name).read_bytes() for name in before} == before
    print(
        "PASS: existing chained global acceptance preserves its parent and exact chain",
        flush=True,
    )

    # A genuinely unenrolled inviter gives no invented human to its local child.
    (ROOT / "legacy-child").mkdir()
    invite, _ = command(
        [
            "id",
            "team",
            "invite",
            "--team",
            "journey-local",
            "--namespace",
            domain,
            "--member-local",
            "--json",
        ],
        cwd="plain",
    )
    assert invite["for_human"] is None, invite
    command(
        [
            "id",
            "team",
            "accept-invite",
            invite["token"],
            "--name",
            "legacy-child",
            "--local",
            "--json",
        ],
        cwd="legacy-child",
    )
    unknown, _ = command(["who", "--json"], cwd="legacy-child")
    assert unknown["outcome"] == "unknown" and unknown["reason"] == "legacy_no_chain", (
        unknown
    )
    assert unknown["human_id"] is None and "chain" not in unknown, unknown
    print("PASS: chainless inviter keeps its local child honestly unknown", flush=True)


def dashboard_agent_adoption(human):
    domain, cwd = "alpha.example.com", "dashboard-agent"
    (ROOT / cwd).mkdir()
    created, prompts = command(
        ["id", "create", "--name", cwd, "--domain", domain, "--root-parent", "--json"],
        cwd=cwd,
    )
    assert prompts == 0 and created["root_parent"]
    person = ["--human", human, "--human-domain", domain]
    invitation, prompts = command(
        [
            "id",
            "child",
            "invite",
            *person,
            "--kind",
            "agent",
            "--recipient",
            "dashboard adoption",
            "--json",
        ]
    )
    assert prompts == 0
    dashboard_command(
        "adoption_request",
        {
            "domain": domain,
            "parent-id": human,
            "invitation": invitation["invitation_id"],
        },
        cwd=cwd,
    )
    request_file = str(ROOT / cwd / "request.json")
    received, _ = command(["id", "child", "receive", request_file, *person, "--json"])
    _, prompts = command(
        [
            "id",
            "child",
            "approve",
            received["request_id"],
            *person,
            "--out",
            str(ROOT / cwd / "response.json"),
        ],
        json_output=False,
    )
    assert prompts == 1
    dashboard_command("adoption_import", {"domain": domain}, cwd=cwd)
    assert_who(
        cwd,
        human,
        [dict(id=human, kind="human"), dict(id=created["did_aw"], kind="agent")],
    )
    home = ROOT / cwd / ".aw"
    record = yaml.safe_load((home / "identity.yaml").read_text())
    record["did_key"], record["domain"] = record["did"], domain
    return public_case(home, record, kind="agent", human=human)


def human_issues_human(human):
    """J1: a registered human admits a second human through the request exchange.

    Both humans share this home and keyring; the two-machine proof is the
    root-human CSR journey (csr_requester and csr_root)."""
    domain = "alpha.example.com"
    issuer = ["--human", human, "--human-domain", domain]
    second, prompts = command(
        ["id", "human", "init", "--domain", domain, "--another", "--json"]
    )
    assert second["status"] == "prepared" and prompts == 2, second
    invitation, prompts = command(
        [
            "id",
            "child",
            "invite",
            *issuer,
            "--kind",
            "human",
            "--recipient",
            "second human",
            "--json",
        ]
    )
    assert prompts == 0 and invitation["parent"] == dict(kind="identity", id=human), (
        invitation
    )
    request_file = str(ROOT / "human-request.json")
    response_file = str(ROOT / "human-response.json")
    text, prompts = command(
        [
            "id",
            "parent",
            "request",
            "--invitation-id",
            invitation["invitation_id"],
            "--human-domain",
            domain,
            "--parent",
            human,
            "--human",
            second["id"],
            "--out",
            request_file,
        ],
        json_output=False,
    )
    assert prompts == 1, text
    (fingerprint,) = re.findall(r"different trusted channel: ([0-9a-f-]+)", text)
    request_id = json.loads(Path(request_file).read_text())["request"]["request_id"]
    received, _ = command(["id", "child", "receive", request_file, *issuer, "--json"])
    assert received["state"] == "pending" and received["fingerprint"] == fingerprint, (
        received
    )
    _, prompts = command(
        ["id", "child", "approve", request_id, *issuer, "--out", response_file],
        json_output=False,
        confirmation="y",
        fingerprint=fingerprint,
    )
    assert prompts == 1
    imported, prompts = command(
        [
            "id",
            "parent",
            "import",
            response_file,
            "--human",
            second["id"],
            "--human-domain",
            domain,
            "--json",
        ]
    )
    assert imported["registration"] == "registered" and prompts == 1, imported
    (home,) = [
        h
        for h in (Path.home() / ".awid/humans" / domain).glob("*")
        if yaml.safe_load((h / "identity.yaml").read_text())["stable_id"]
        == second["id"]
    ]
    record = yaml.safe_load((home / "identity.yaml").read_text())
    assert record["state"] == "registered", record
    leaf = json.loads((home / "id-chain.json").read_text())["certificates"][-1][
        "certificate"
    ]
    assert leaf["id"] == second["id"] and leaf["kind"] == "human", leaf
    assert leaf["parent"] == dict(kind="identity", id=human), leaf
    print(
        "PASS: a registered human admits a second human through invite, request, y-approval over a PTY and import",
        flush=True,
    )
    return public_case(home, record, kind="human", human=second["id"])


def assert_revoked(cwd, expected_id):
    """A revoked ID, or an agent whose human is revoked, traces to no one."""
    result, prompts = command(["who", "--json"], cwd=cwd)
    assert prompts == 0 and result["id"] == expected_id, result
    assert result["outcome"] == "unknown" and result["reason"] == "revoked", result
    assert result["identity_valid"] is False, result
    assert result["human_id"] is None and result["kind"] is None, result


def agent_under(human, name):
    (ROOT / name).mkdir()
    agent, prompts = command(
        [
            "id",
            "create",
            "--name",
            name,
            "--domain",
            "alpha.example.com",
            "--human-parent",
            human,
            "--human",
            human,
            "--human-domain",
            "alpha.example.com",
            "--json",
        ],
        cwd=name,
    )
    assert agent["human_parent"] == human and prompts == 1, agent
    return agent


def revoked_inviter(human):
    """A revoked inviter issues nothing and never falls back to chainless."""
    domain = "alpha.example.com"
    inviter = agent_under(human, "revoked-inviter")
    assert_who(
        "revoked-inviter",
        human,
        [dict(id=human, kind="human"), dict(id=inviter["did_aw"], kind="agent")],
    )
    team = ["--team", "revoked-inviter", "--namespace", domain]
    command(
        [
            "id",
            "team",
            "create",
            "--name",
            "revoked-inviter",
            "--namespace",
            domain,
            "--registry",
            "http://awid-a:8010",
            "--json",
        ],
        cwd="revoked-inviter",
    )
    invite, prompts = command(
        ["id", "team", "invite", *team, "--member-local", "--json"],
        cwd="revoked-inviter",
    )
    assert prompts == 0 and invite["for_human"] == human, invite
    issuer = ROOT / "revoked-inviter/.aw"

    def issuer_state():
        return {
            p.relative_to(issuer).as_posix(): p.read_bytes()
            for directory in ("id-issuance", "invitations")
            for p in (issuer / directory).glob("*.json")
        }

    revoked, prompts = command(
        ["id", "revoke", inviter["did_aw"], "--json"], cwd="revoked-inviter"
    )
    assert prompts == 0 and revoked["id"] == inviter["did_aw"], revoked
    assert_revoked("revoked-inviter", inviter["did_aw"])
    before = issuer_state()
    assert any(name.startswith("invitations/") for name in before), before

    (ROOT / "revoked-child").mkdir()
    home = ROOT / "revoked-child/.aw"
    command(
        [
            "--identity-home",
            str(home),
            "id",
            "team",
            "accept-invite",
            invite["token"],
            "--name",
            "revoked-child",
            "--local",
            "--json",
        ],
        cwd="revoked-child",
        refusal="revoked",
    )
    for name in ("identity.yaml", "signing.key", "id-chain.json"):
        assert not (home / name).exists(), name
    assert issuer_state() == before
    print(
        "PASS: acceptance after inviter revocation creates no identity and issues nothing",
        flush=True,
    )

    command(
        ["id", "team", "invite", *team, "--member-local", "--json"],
        cwd="revoked-inviter",
        refusal="revoked",
    )
    assert issuer_state() == before
    print(
        "PASS: a revoked inviter cannot create a local invite or fall back to chainless",
        flush=True,
    )


def revoked_case(name, agent):
    home = ROOT / name / ".aw"
    record = yaml.safe_load((home / "identity.yaml").read_text())
    record["did_key"] = record["did"]
    record["domain"] = "alpha.example.com"
    return dict(public_case(home, record, kind="agent", human=""), Reason="revoked")


def deployment_root_attribution(human):
    """One deliberate human endorsement, then local spawning without a prompt.

    Ancestry is signed by each parent. Membership uses the separate team
    controller available on this disposable same-user deployment; this is
    not membership inheritance or protected per-instance custody.
    """
    domain = "alpha.example.com"
    root_name = "deployment-root"
    root = agent_under(human, root_name)
    links = [dict(id=human, kind="human"), dict(id=root["did_aw"], kind="agent")]
    assert_who(root_name, human, links)
    root_home = ROOT / root_name / ".aw"
    root_record = yaml.safe_load((root_home / "identity.yaml").read_text())
    assert root_record["stable_id"] == root["did_aw"]
    assert root_record["registry_status"] == "registered", root_record
    team = ["--team", "deployment", "--namespace", domain]

    def unattended(args, cwd=root_name):
        result, prompts = command(args, cwd=cwd)
        assert prompts == 0, result
        return result

    created = unattended(
        [
            "id",
            "team",
            "create",
            "--name",
            "deployment",
            "--namespace",
            domain,
            "--registry",
            "http://awid-a:8010",
            "--json",
        ]
    )
    invite = unattended(["id", "team", "invite", *team, "--member-global", "--json"])
    assert invite["for_human"] == human, invite
    unattended(
        [
            "id",
            "team",
            "accept-invite",
            invite["token"],
            "--name",
            root_name,
            "--global",
            "--json",
        ]
    )
    unattended(
        [
            "init",
            "--url",
            "http://aweb-a:8000",
            "--name",
            root_name,
            "--do-not-touch-agents-md",
            "--json",
        ]
    )
    identities = [(root_name, root["did_aw"], root_record["did"])]
    preserved = {}
    parent_name = root_name
    for name in ("deployment-child", "deployment-grandchild"):
        # join-from creates under this parent; both have the expected human,
        # so the default invite condition is fulfilled by the new child.
        (ROOT / name).mkdir()
        unattended(
            [
                "init",
                "--join-from",
                str(ROOT / parent_name),
                "--join-team",
                created["team_id"],
                "--name",
                name,
                "--do-not-touch-agents-md",
                "--json",
            ],
            cwd=name,
        )
        home = ROOT / name / ".aw"
        record = yaml.safe_load((home / "identity.yaml").read_text())
        did = record["did"]
        assert did.startswith("did:key:") and not record.get("stable_id"), record
        links = [*links, dict(id=did, kind="agent")]
        assert_who(name, human, links)
        bundle = json.loads((home / "id-chain.json").read_text())
        leaf = bundle["certificates"][-1]["certificate"]
        assert leaf["parent"] == dict(kind="identity", id=identities[-1][1]), leaf
        assert leaf["issuer_key"] == identities[-1][2], leaf
        identities.append((name, did, did))
        preserved[name] = {
            p.name: p.read_bytes()
            for p in (
                home / "identity.yaml",
                home / "signing.key",
                home / "id-chain.json",
            )
        }
        parent_name = name

    before = unattended(["id", "team", "members", *team, "--json"])
    members = {row["alias"]: row for row in before["members"]}
    assert set(members) == {name for name, _, _ in identities}, before
    for name, _, key in identities:
        assert members[name]["member_did_key"] == key and not members[name].get(
            "revoked_at"
        )
        unattended(["mail", "inbox", "--json"], cwd=name)
    print(
        "PASS: one registered root endorsement; local child and grandchild inherit human attribution without prompts",
        flush=True,
    )

    revoked, prompts = command(
        [
            "id",
            "revoke",
            root["did_aw"],
            "--human",
            human,
            "--human-domain",
            domain,
            "--json",
        ]
    )
    assert prompts == 1 and revoked["id"] == root["did_aw"], revoked
    cases = []
    for name, did, key in identities:
        assert_revoked(name, did)
        # These are actual team-authenticated server reads, not only local
        # certificate files. Revoking ancestry must not revoke membership.
        unattended(["mail", "inbox", "--json"], cwd=name)
        home = ROOT / name / ".aw"
        for filename, data in preserved.get(name, {}).items():
            assert (home / filename).read_bytes() == data
        record = dict(stable_id=did, did_key=key, domain=domain)
        cases.append(dict(public_case(home, record, kind="agent"), Reason="revoked"))
    after = unattended(["id", "team", "members", *team, "--json"])
    assert {row["alias"]: row for row in after["members"]} == members, after

    # Neighbor: explicit team-controller removal changes membership alone.
    removed = unattended(
        [
            "id",
            "team",
            "remove-member",
            *team,
            "--cert-id",
            members["deployment-grandchild"]["certificate_id"],
            "--json",
        ]
    )
    assert (
        removed["certificate_id"] == members["deployment-grandchild"]["certificate_id"]
    ), removed
    remaining = unattended(["id", "team", "members", *team, "--json"])
    assert {row["alias"]: row for row in remaining["members"]} == {
        name: row for name, row in members.items() if name != "deployment-grandchild"
    }, remaining
    print(
        "PASS: root revocation invalidates both descendant chains; team membership survives until separately removed",
        flush=True,
    )
    return cases


def revocations(human):
    """aw id revoke by the identity itself, its human and the namespace root (§3)."""
    domain = "alpha.example.com"
    cases = []

    itself = agent_under(human, "revoke-self")
    revoked, prompts = command(
        ["id", "revoke", itself["did_aw"], "--json"], cwd="revoke-self"
    )
    assert prompts == 0 and revoked["id"] == itself["did_aw"], revoked
    assert revoked["effective_from"] == revoked["revoked_at"], revoked
    assert_revoked("revoke-self", itself["did_aw"])
    again, prompts = command(
        ["id", "revoke", itself["did_aw"], "--json"], cwd="revoke-self"
    )
    assert prompts == 0 and again == revoked, again
    cases.append(revoked_case("revoke-self", itself))
    print(
        "PASS: an agent revokes itself from AWID's time; a repeat is the same revocation",
        flush=True,
    )

    child = agent_under(human, "revoke-child")
    as_human = ["--human", human, "--human-domain", domain]
    command(
        [
            "id",
            "revoke",
            child["did_aw"],
            *as_human,
            "--cutoff",
            "2026-01-01T00:00:00Z",
        ],
        refusal="only --as-root may set --cutoff",
    )
    revoked, prompts = command(["id", "revoke", child["did_aw"], *as_human, "--json"])
    assert prompts == 1 and revoked["effective_from"] == revoked["revoked_at"], revoked
    assert_revoked("revoke-child", child["did_aw"])
    cases.append(revoked_case("revoke-child", child))
    print(
        "PASS: a human revokes its agent with one signature; it may not set a cutoff",
        flush=True,
    )

    # J10, scoped: the root admits a replacement and revokes the departing
    # human now. Its agents trace to no human; nothing is re-parented.
    departing, prompts = command(
        ["id", "human", "init", "--domain", domain, "--as-root", "--another", "--json"]
    )
    assert departing["status"] == "registered" and prompts == 3, departing
    orphan = agent_under(departing["id"], "revoke-orphan")
    replacement, prompts = command(
        ["id", "human", "init", "--domain", domain, "--as-root", "--another", "--json"]
    )
    assert replacement["status"] == "registered" and prompts == 3, replacement
    revoked, prompts = command(
        ["id", "revoke", departing["id"], "--as-root", "--domain", domain, "--json"]
    )
    assert prompts == 0 and revoked["effective_from"] == revoked["revoked_at"], revoked
    assert_revoked("revoke-orphan", orphan["did_aw"])
    for record_id, case_kind, reason in (
        (departing["id"], "human", "revoked"),
        (replacement["id"], "human", ""),
    ):
        (home,) = [
            h
            for h in (Path.home() / ".awid/humans" / domain).glob("*")
            if yaml.safe_load((h / "identity.yaml").read_text())["stable_id"]
            == record_id
        ]
        record = yaml.safe_load((home / "identity.yaml").read_text())
        case = public_case(home, record, kind=case_kind, human=record_id)
        cases.append(dict(case, Reason=reason) if reason else case)
    cases.append(revoked_case("revoke-orphan", orphan))
    print(
        "PASS: the root admits a replacement human and revokes the departing one; its agent traces to no human",
        flush=True,
    )
    return cases


def delegated_namespace():
    """The child's own root is witnessed under alpha's inherited TXT."""
    domain = "delegated.alpha.example.com"
    cwd = "delegated-child"
    (ROOT / cwd).mkdir()
    command(
        [
            "id",
            "namespace",
            "prepare-controller",
            "--domain",
            domain,
            "--registry",
            "http://awid-a:8010",
            "--json",
        ],
        cwd=cwd,
    )
    # Alpha exists by this point. The host registers this child with its
    # parent's signature, without adding any child TXT record.
    barrier("register-delegated-child")
    created, prompts = command(
        [
            "id",
            "create",
            "--name",
            "delegated-child",
            "--domain",
            domain,
            "--registry",
            "http://awid-a:8010",
            "--root-parent",
            "--json",
        ],
        cwd=cwd,
    )
    assert created["root_parent"] and prompts == 0, created
    assert_who(cwd, "", [dict(id=created["did_aw"], kind="agent")])
    home = ROOT / cwd / ".aw"
    record = yaml.safe_load((home / "identity.yaml").read_text())
    record["did_key"], record["domain"] = record["did"], domain

    # The same ancestor also resolves an unregistered sibling. Discovery
    # alone must not admit it, and refusal must leave no agent behind.
    missing = "absent.alpha.example.com"
    (ROOT / "absent-child").mkdir()
    command(
        [
            "id",
            "namespace",
            "prepare-controller",
            "--domain",
            missing,
            "--registry",
            "http://awid-a:8010",
            "--json",
        ],
        cwd="absent-child",
    )
    command(
        [
            "id",
            "create",
            "--name",
            "absent-child",
            "--domain",
            missing,
            "--registry",
            "http://awid-a:8010",
            "--root-parent",
            "--json",
        ],
        cwd="absent-child",
        refusal="evidence_unavailable",
    )
    for filename in ("identity.yaml", "signing.key", "id-chain.json"):
        assert not (ROOT / "absent-child/.aw" / filename).exists()
    print(
        "PASS: delegated child root creation and aw who verify without child TXT; missing sibling refuses before agent creation",
        flush=True,
    )
    return public_case(home, record, kind="agent")


def main():
    assert not os.environ.get("AWID_SKIP_DNS_VERIFY")
    assert os.environ.get("DBUS_SESSION_BUS_ADDRESS")
    if sys.argv[1:] == ["--prepare-local-human"]:
        prepare_local_human()
        print("actual journey local human preparation PASS", flush=True)
        return
    if "--csr-requester" in sys.argv:
        csr_requester()
        return
    if "--csr-root" in sys.argv:
        # The CSR producer's namespace-root side alone, for a run whose own
        # setup holds PERSON_DOMAIN's controller key in this HOME: it does not
        # run the rest of this journey.
        (ROOT / "alice").mkdir(exist_ok=True)
        csr_root()
        return
    if os.environ.get("AWEB_CROSS_REGISTRY_CSR") == "1":
        for group in ("child", "parent"):
            help_text = subprocess.check_output(
                ["aw", "id", group, "--help"], text=True
            )
            assert ("invite" if group == "child" else "request") in help_text
    human, prompts = command(
        ["id", "human", "init", "--domain", "alpha.example.com", "--as-root", "--json"]
    )
    assert human["status"] == "registered" and prompts == 3, human
    (human_home,) = (Path.home() / ".awid/humans/alpha.example.com").glob("*")
    human_record = yaml.safe_load((human_home / "identity.yaml").read_text())
    assert human_record["stable_id"] == human["id"]
    print(
        "PASS: namespace, root human issuance and human certificate registration through real Secret Service + PTY",
        flush=True,
    )
    if os.environ.get("AWEB_B10_CONTINUATION") == "1":
        # The focused B10 run: the namespace and its root are set up above, so
        # the CSR producer's root side runs now and the requester continues
        # into B10. The rest of this journey is not run.
        csr_root()
        return

    args = [
        "id",
        "create",
        "--name",
        "alice",
        "--domain",
        "alpha.example.com",
        "--human-parent",
        human["id"],
        "--human",
        human["id"],
        "--human-domain",
        "alpha.example.com",
        "--json",
    ]
    command(args, fail_registration=True)
    identity_path = ROOT / "alice/.aw/identity.yaml"
    before_identity = identity_path.read_bytes()
    before_key = (identity_path.parent / "signing.key").read_bytes()
    entries = list((human_home / "id-issuance").glob("*.json"))
    assert len(entries) == 1, entries
    entry_bytes = entries[0].read_bytes()
    entry = json.loads(entry_bytes)
    assert not (identity_path.parent / "id-chain.json").exists()
    barrier("start-awid")
    resumed, prompts = command(args)
    assert resumed["status"] == "chain_installed" and prompts == 0, resumed
    assert identity_path.read_bytes() == before_identity
    assert (identity_path.parent / "signing.key").read_bytes() == before_key
    assert list((human_home / "id-issuance").glob("*.json")) == entries
    assert entries[0].read_bytes() == entry_bytes
    alice_bundle = json.loads((identity_path.parent / "id-chain.json").read_text())
    assert alice_bundle["certificates"][-1] == entry["signed"]
    print(
        "PASS: failed agent certificate registration resumes unchanged with one issuance entry",
        flush=True,
    )

    (ROOT / "fresh").mkdir()
    fresh, prompts = command(
        [
            "id",
            "create",
            "--name",
            "fresh",
            "--domain",
            "alpha.example.com",
            "--human-parent",
            human["id"],
            "--human",
            human["id"],
            "--human-domain",
            "alpha.example.com",
            "--json",
        ],
        cwd="fresh",
    )
    assert fresh["human_parent"] == human["id"] and prompts == 1
    print(
        "PASS: fresh --human-parent issuance and agent certificate registration",
        flush=True,
    )

    bob, prompts = command(
        [
            "id",
            "create",
            "--name",
            "bob",
            "--domain",
            "beta.example.net",
            "--root-parent",
            "--json",
        ],
        cwd="bob",
    )
    assert bob["root_parent"] and prompts == 0, bob
    print("PASS: --root-parent issuance and agent certificate registration", flush=True)

    for name, identity in (("alice", resumed), ("fresh", fresh)):
        assert_who(
            name,
            human["id"],
            [
                dict(id=human["id"], kind="human"),
                dict(id=identity["did_aw"], kind="agent"),
            ],
        )
    assert_who("bob", "", [dict(id=bob["did_aw"], kind="agent")])
    dashboard_case = dashboard_agent_adoption(human["id"])
    local_case = local_child_resign(human["id"], fresh)
    unenrolled_creations("fresh", human["id"])
    revoked_inviter(human["id"])
    second_human_case = human_issues_human(human["id"])
    deployment_cases = deployment_root_attribution(human["id"])
    revoked_cases = revocations(human["id"])
    cases = [
        public_case(human_home, human_record, kind="human", human=human["id"]),
        local_case,
        second_human_case,
        dashboard_case,
        *deployment_cases,
        *revoked_cases,
    ]
    for name, parent in [("alice", human["id"]), ("fresh", human["id"]), ("bob", "")]:
        home = ROOT / name / ".aw"
        record = yaml.safe_load((home / "identity.yaml").read_text())
        # Worktree identities encode DID as did, while human records use did_key.
        record["did_key"] = record["did"]
        record["domain"] = "beta.example.net" if name == "bob" else "alpha.example.com"
        cases.append(public_case(home, record, kind="agent", human=parent))
    if os.environ.get("AWEB_CROSS_REGISTRY_CSR") == "1":
        cases.append(csr_root())
    completed = {
        json.loads(line)["name"]
        for line in (ROOT / "dashboard-commands.jsonl").read_text().splitlines()
    }
    expected = (
        set(DASHBOARD_COMMANDS)
        if os.environ.get("AWEB_CROSS_REGISTRY_CSR") == "1"
        else {"adoption_request", "adoption_import"}
    )
    assert expected <= completed, "dashboard_command_not_executed"
    print("PASS: literal Cloud dashboard commands execute unchanged", flush=True)
    cases.append(delegated_namespace())
    (ROOT / "journey-public.json").write_text(json.dumps(cases))
    (ROOT / "alice-create.json").write_text(json.dumps(resumed))
    (ROOT / "bob-create.json").write_text(json.dumps(bob))


if __name__ == "__main__":
    if sys.argv[1:] == ["--prepare-local-human"]:
        import resource

        Path.home().mkdir(parents=True, exist_ok=True)
        home = Path.home().stat()
        print(
            json.dumps(
                dict(
                    uid=os.getuid(),
                    gid=os.getgid(),
                    home_uid=home.st_uid,
                    home_gid=home.st_gid,
                    home_mode=oct(home.st_mode & 0o777),
                    memlock=resource.getrlimit(resource.RLIMIT_MEMLOCK),
                    cap_eff=next(
                        line
                        for line in Path("/proc/self/status").read_text().splitlines()
                        if line.startswith("CapEff:")
                    ),
                )
            ),
            flush=True,
        )
    # Secret Service is a real D-Bus service, shared by all aw processes in
    # this session. Its disposable collection has no developer credentials.
    runtime = Path("/tmp/journey-runtime")
    runtime.mkdir(mode=0o700, exist_ok=True)
    os.environ["XDG_RUNTIME_DIR"] = str(runtime)
    subprocess.run(
        ["gnome-keyring-daemon", "--unlock", "--components=secrets"],
        input=b"disposable collection password",
        check=True,
        stdout=subprocess.DEVNULL,
    )
    subprocess.run(
        ["gnome-keyring-daemon", "--start", "--components=secrets"],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    main()

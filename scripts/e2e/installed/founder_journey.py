"""One founder case's journey in its own held world (scripts/e2e/installed_world.py), judged step by step.

    founder_journey.py WORK CASE ARCHIVE INSTALLER RECEIPT READ

ARCHIVE, INSTALLER and RECEIPT are the candidate's linux/amd64 release pair (aweb-<version>-linux-amd64.tar.gz, its
aweb-release-pair installer and build-receipt.json) and READ its founder-read, all already checked by hash. The CLI
container installs the archive with that installer (kept only when its framework digests to the receipt's bundle),
and every native call is the installed aweb on PATH, whose bytes must be the receipt's executable, in one labelled
container on the world's network (the world's resolver, the run CA, the host
user, HOME=/w/user (its own 0700 home in the run mount), stdin closed, no terminal) as `docker exec` into it; each reader is its own container mounting only
the one expected answer, the run CA and founder-read. Each call's argv, exit, stdout and stderr are kept under
WORK/calls, numbered in order. The first unexpected result stops the journey: WORK/journey.json names its step and
why, and nothing after it runs. A call is bounded (CALL_TIMEOUT): its argv is kept before it starts, and one that
cannot launch or does not answer in time is kept as such, with whatever output it gave, and stops the journey; the
verdict is written on every path, and the world's teardown stays with the world's owner, the lane. No call is repeated except where a case specifies the same command again, and that
is its own numbered step.

The answers are aweb 9f12d80b's (internal/orgcreate Result, printed once by internal/foundercli WriteAnswer for the
installed aweb front, cli/go/aweb/cmd/aweb/org.go; a failed call's stdout holds that same answer, as cmd/aweb's
reportCLIError writes no envelope once stdout is written). The cases (Install,
thread b40444a1):
  w1  prepare; a finish before DNS is pending; publish; create; the same create again; a neighbour's TXT gives
      dns_authority_conflict; the original TXT restored; the same create again; then the original controller and
      admin keys with another fresh subject, from a fresh home, refuse organisation_already_founded, and the
      reader and roster still show exactly the original; an ordinary later admin (local member, another alias)
      admitted with the original admin key from a fresh local standing home, after which the same create still completes with exactly two rows;
      the original's certificate revoked, after which the create refuses admin_membership_not_current, the reader
      refuses, and only the later member stays active
  w2  a separate prepare supplies three protected keys; publish; a direct create into a fresh home, registry
      discovered from DNS (AWID_REGISTRY_URL names the world's origin for the CLI's transport)
  w3  prepare; publish; create --prove-human refuses proof_unavailable with nothing public; the finish command
      without the flag refuses the same
  w4  prepare --registry https://registry.founder.test; publish; create (that world serves only that origin)
  l1-l6  prepare; publish; create with the designated write's answer lost after it committed (any nonzero exit,
      kept); exactly that loss recorded; the same create once more completes with every original
  o   your own servers, a colleague in (docs/own-servers-install.md; aweb-adyx.43): the organisation founded at its
      own registry, its teams served by its own server with member standing on, as server/docker-compose.own.yml
      sets it; a colleague whose ID is in their own namespace at the same registry (their own founding there, the
      selected person a colleague signed in elsewhere also is) invited into main by ID as the guide says, joined
      from their home, mail both ways and synced; the founder's key holder running in her wake service; the
      colleague adds their computer and starts an agent there, which the key holder lets into main; mail both
      ways between that agent and the founder; the colleague and the agent removed. A colleague whose ID is at
      another registry is the manual case (scripts/e2e/manual/own_servers_colleague.md)
"""

import base64
import hashlib
import importlib.util
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import seat_case  # noqa: E402

DOMAIN = "awebai.org"
NAME = "founders"
# The candidate CLI's command name, as its finish_command spells it (orgcreate CommandName): the installed aweb.
CLI = "aweb"
# Where the CLI container installs the pinned release pair with its own installer; PATH finds aweb only there. It
# sits in the run's own 0700 bind mount: the installer refuses a destination whose controlling directory another
# user can write, as /tmp is (mode 1777).
INSTALLED = "/w/aweb-pair"
DEFAULT_ORIGIN = "https://api.awdid.org"
# The world's aweb server (installed_world.SERVER_HOST), which a founding at DEFAULT_ORIGIN names to serve its teams.
SERVICE = "https://service.awebai.org"
SELF_HOSTED_ORIGIN = "https://registry.founder.test"
# Case o: the colleague's HOME, their organisation's directory, and the directory `team join` leaves them in their
# home for the organisation they joined (aweb join_start.go startDirectory: the domain's first label).
COLLEAGUE_HOME = "/w/bob"
COLLEAGUE_ORG = "/w/bob-org"
COLLEAGUE_START = f"{COLLEAGUE_HOME}/awebai"
# Case o: the founder's wake service, its output kept beside the case, and how long its key holder has to say
# what it holds.
FOUNDER_WAKE_LOG = "/w/founder-wake.log"
FOUNDER_WAKE_PID = "/w/founder-wake.pid"
KEY_HOLDER_WAIT = 60
# Case o: how much of the founder's wake service's log is kept as evidence, screened.
WAKE_LOG_LINES = 40
# Case o: how long a mail sync has to show the message it is checked for and the receipt after it.
SYNC_WAIT = 30
# Case o: a removed member's send is refused, in its --json error envelope (aweb errors.go errorEnvelope), by its
# revoked certificate, or by the server's team feed denying its team statement: standing_denied with the team
# statement's invalidation (aweb standing_admission._statement_refusal; awid member_standing "credential standing was
# invalidated"). No other standing refusal is a revocation's.
CERTIFICATE_REVOKED = "certificate_revoked"
TEAM_INVALIDATED = "team statement: credential standing was invalidated"
# Case o: how long a removal has to reach the server (its standing feed is read every 5 s: awid member_standing
# FeedFollower), tried every REMOVAL_EVERY seconds.
REMOVAL_WAIT = 60
REMOVAL_EVERY = 3
# How long a service that has just begun to follow its registry may say that it cannot check a member yet, and
# how often the same command is given again until then.
STANDING_WAIT = 30
STANDING_EVERY = 3
# A long run of token characters, which a kept log line never shows.
SECRET_LIKE = re.compile(r"[A-Za-z0-9_+/=-]{32,}")
# The fields a founding original keeps from its preparation to every completion of it.
ORIGINAL = (
    "founder_id",
    "founder_key",
    "admin_team_id",
    "registry_url",
    "dns",
    "admin_certificate",
    "main_team_id",
    "main_certificate",
    "organisation",
)
# The case table: each world's origin; for l1-l7 the one write whose answer is lost, and whether the founder chain
# was already issued before it (orgcreate finish: the chain after the namespace registration, before the subject
# mapping), so that the failed answer must carry it.
# A direct create signs its teams' certificates and organisation itself; the keys and IDs are the prepared ones.
DIRECT = (
    "founder_id",
    "founder_key",
    "admin_team_id",
    "main_team_id",
    "registry_url",
    "dns",
)
# Every native, reader, Docker and world call is bounded; a call past it is kept as timed out, its effect unknown.
CALL_TIMEOUT = 600
# The joined case (j): the second founding's domain and the outside person's issuer namespace, both served by the
# world's one registry beside awebai.org (founder_world FOUNDER_NAMESPACES, in this order).
SECOND_DOMAIN = "second-org.test"
PERSON_DOMAIN = "bob-issuer.test"
JOINED_NAMESPACES = [DOMAIN, SECOND_DOMAIN, PERSON_DOMAIN]
# The person role: the reviewed E5 person image (its own user and HOME, dbus and gnome-keyring for a Secret Service
# keychain), with the candidate pair installed into that user's own home; its terminals are driven by the reviewed
# E5 adapter's terminal() and json_answer(), imported and never copied.
# The person image is built by the lane from installed/person.Dockerfile and named by its id, read once at start.
PERSON_IMAGE_ENV = "INSTALLED_PERSON_IMAGE"
PERSON_INSTALLED = "/home/person/aweb-pair"
PERSON_BUS = "unix:path=/tmp/joined-person-bus"
PERSON_RUNTIME = "/tmp/joined-person-runtime"
# A second person of the same namespace needs her own HOME: init refuses a second human of a namespace in a HOME
# that already holds one (aweb id_human.go:103-122, refuseQuietSecondHuman). Hers is inside the person user's own
# home, 0700; the session bus and the Secret Service are shared, their entries keyed by each person's did:aw.
SECOND_PERSON_HOME = "/home/person/carol"
# The machine a person adds is its own computer: the machine image's user, with the pair installed into its own home
# and its identity home beside it, on that container's own storage. Only request and response files cross the
# exchange directory; the machine's key never does.
MACHINE_IMAGE_ENV = "INSTALLED_MACHINE_IMAGE"
MACHINE_USER_HOME = "/home/machine"
MACHINE_INSTALLED = f"{MACHINE_USER_HOME}/aweb-pair"
MACHINE_HOME = f"{MACHINE_USER_HOME}/identity"
# Case s: the soul that ships with aweb, which the first team offers.
FIRST_SOUL = "aweb-agent"
KERNEL_RECORDS = (".oats-native-record", ".oats-retirement")
# Where the pair's package catalog has oats.framework (framework/package-catalog.json).
FRAMEWORK_URL = "https://github.com/awebai/aweb.git"
REPO_ROOT = HERE.parents[2]
ADAPTER = HERE / "e5-person-pty.py"
# The world a case runs in, held by the lane (scripts/e2e/installed_world.py).
WORLD = HERE.parent / "installed_world.py"
# The issuer of the person's namespace: its own root identity home and user home in the CLI container.
ISSUER_HOME = "HOME=/w/issuer"
ISSUER_ROOT = "/w/rx"


class Unexpected(Exception):
    pass


@dataclass
class Expect:
    exit: object  # 0 or "nonzero"
    status: str
    code: str
    proof: bool = False
    # Whether the answer names the world's server; by default a creation at DEFAULT_ORIGIN does.
    served: bool | None = None


def check_answer(
    answer: dict, exit_code: int, expect: Expect, registry: str, domain: str = DOMAIN
) -> None:
    exit_ok = exit_code == 0 if expect.exit == 0 else exit_code != 0
    seen = {
        k: answer.get(k)
        for k in (
            "status",
            "code",
            "domain",
            "registry_url",
            "proof_requested",
            "creation_grade",
        )
    }
    dns = answer.get("dns") or {}
    want_value = dns.get("value", "")
    served = (
        expect.served
        if expect.served is not None
        else expect.status == "created" and registry == DEFAULT_ORIGIN
    )
    if not (
        exit_ok
        and answer.get("service_url") == (SERVICE if served else None)
        and seen
        == {
            "status": expect.status,
            "code": expect.code,
            "domain": domain,
            "registry_url": registry,
            "proof_requested": expect.proof,
            "creation_grade": "unproved",
        }
        and dns.get("name") == f"_awid.{domain}"
        and want_value.startswith("awid=v1; controller=did:key:")
        and want_value.endswith(f"; registry={registry};")
    ):
        raise Unexpected(
            f"exit {exit_code}, answer {seen}, service {answer.get('service_url')}, dns {dns}; expected exit {expect.exit}, {expect}"
        )


def check_originals(original: dict, answer: dict, fields) -> None:
    changed = [f for f in fields if answer.get(f) != original.get(f)]
    if changed:
        raise Unexpected(f"the answer's {changed} differ from the original's")


def check_chain(failed: dict, completed: dict, required: bool) -> None:
    """A failed call's answer carries the original chain it retained (aweb c1ab2dfc Create); once issued, it must."""
    chain = failed.get("founder_chain")
    if (chain is None and required) or (
        chain is not None and chain != completed.get("founder_chain")
    ):
        raise Unexpected(
            f"the failed call's founder_chain is {'absent' if chain is None else 'not the completion' + chr(39) + 's'}"
        )


def finish_argv(answer: dict, name: str, domain: str = DOMAIN) -> list[str]:
    """The answer's finish command as argv, NAME supplied: exactly aw org create --root-domain DOMAIN NAME --home
    HOME [--prove-human]; then --service, at DEFAULT_ORIGIN."""
    try:
        argv = shlex.split(answer.get("finish_command", ""))
    except ValueError as error:
        raise Unexpected(f"the finish command does not parse: {error}") from error
    shape = (
        argv[:5] == [CLI, "org", "create", "--root-domain", domain]
        and len(argv) in (8, 9)
        and argv[5] in ("NAME", name)
        and argv[6] == "--home"
        and argv[7].startswith("/w/homes/")
        and (len(argv) == 8 or argv[8] == "--prove-human")
    )
    if not shape:
        raise Unexpected(
            f"the finish command {answer.get('finish_command')!r} is not the expected shape"
        )
    argv[5] = name
    if answer["registry_url"] == DEFAULT_ORIGIN:
        argv += ["--service", SERVICE]
    return argv


def check_reader(
    verdict,
    exit_code: int,
    answer: dict,
    mode: str,
    stderr: str = "",
    domain: str = DOMAIN,
) -> None:
    """The reader's verdict for ANSWER in MODE. "refused" is only founder-read's own refusal (exit 1, no verdict)
    naming the original admin certificate as revoked, in the SDK's words (awid team_certificate_current.go:
    "certificate ID of TEAM was revoked"); a Docker, exec, registry-unavailable or any other failure is not it."""
    if mode == "refused":
        certificate = answer.get("admin_certificate") or {}
        revoked = f"certificate {certificate.get('certificate_id')} of {certificate.get('team_id')} was revoked"
        if exit_code != 1 or verdict is not None or revoked not in stderr:
            raise Unexpected(
                f"the reader exited {exit_code} with {verdict} and {stderr.strip()[:200]!r}; expected "
                f"exit 1, no verdict, and {revoked!r}"
            )
        return
    want = {
        "verified": True,
        "mode": mode,
        "domain": domain,
        "registry_url": answer.get("registry_url"),
        "founder_id": answer.get("founder_id"),
        "founder_key": answer.get("founder_key"),
        "admin_team_id": answer.get("admin_team_id"),
    }
    if exit_code != 0 or verdict != want:
        raise Unexpected(
            f"the reader exited {exit_code} with {verdict}; expected {want}"
        )


def check_roster(
    rows: list,
    answer: dict,
    others=(),
    original: bool = True,
    domain: str = DOMAIN,
    team: str = "admin",
) -> None:
    """The unrevoked certificates of DOMAIN's TEAM, admin or main: exactly the original founder's (unless revoked)
    and OTHERS."""
    certificate = answer.get(f"{team}_certificate") or {}
    founder = {
        "domain": domain,
        "name": team,
        "team_did_key": certificate.get("team_did_key"),
        "certificate_id": certificate.get("certificate_id"),
        "member_did_key": answer.get("founder_key"),
        "member_did_aw": answer.get("founder_id"),
        "alias": "founder",
        "identity_scope": "global",
    }
    want = sorted(
        [founder] * original + list(others), key=lambda row: row["certificate_id"]
    )
    if sorted(rows, key=lambda row: row.get("certificate_id", "")) != want:
        raise Unexpected(
            f"the {team} team's unrevoked certificates are {rows}; expected exactly {want}"
        )


# The repository the release pair's build stamps as commit_repo (scripts/build-aweb-dev-pair.sh).
COMMIT_REPO = "github.com/awebai/aweb"


def check_version(stdout: str, exit_code: int, version: str, revision: str) -> None:
    """The installed aweb's `version --json`: exactly its four fields (cmd/aweb versionAnswer), naming the
    receipt's version and source revision and the stamped repository; `built` is kept as metadata, not judged."""
    lines = stdout.splitlines()
    try:
        answer = json.loads(lines[0]) if len(lines) == 1 else None
    except ValueError:
        answer = None
    if (
        exit_code != 0
        or not isinstance(answer, dict)
        or set(answer) != {"version", "commit", "commit_repo", "built"}
        or answer["version"] != version
        or answer["commit"] != revision
        or answer["commit_repo"] != COMMIT_REPO
    ):
        raise Unexpected(
            f"the installed aweb's version --json exited {exit_code} with {stdout!r}; expected {version} at "
            f"{revision}"
        )


def check_installed(stdout: str, exit_code: int, executable_sha256: str) -> None:
    """`command -v aweb` and its sha256sum: the aweb on PATH is the installed pair's, and its bytes the receipt's."""
    lines = stdout.splitlines()
    want = [f"{INSTALLED}/{CLI}", f"{executable_sha256}  {INSTALLED}/{CLI}"]
    if exit_code != 0 or lines != want:
        raise Unexpected(
            f"the installed {CLI} check exited {exit_code} with {lines}; expected {want}"
        )


INVITATION_PREFIX = "aweb_team_invitation_v1_"


def founder_invitation(created: dict) -> str:
    """The coordinate-only invitation for the original founder's own admin membership, built from the public create
    answer (Install aafb0879; aweb team_invite.go:43-47, 498-504, 549-560): it names, and does not mint, the
    original certificate; join fetches, verifies and installs it."""
    dto = {
        "v": 1,
        "team_id": f"admin:{created['domain']}",
        "registry_url": created["registry_url"],
        "certificate_id": created["admin_certificate"]["certificate_id"],
        "member_did_aw": created["founder_id"],
        "member_domain": created["domain"],
    }
    body = base64.urlsafe_b64encode(
        json.dumps(dto, separators=(",", ":")).encode("utf-8")
    ).rstrip(b"=")
    return INVITATION_PREFIX + body.decode("ascii") + "\n"


def main_person_row(
    created: dict, certificate_id: str, person: str, key: str, domain: str
) -> dict:
    """Case o: the main team's unrevoked certificate row for the colleague PERSON of DOMAIN, invited by ID: global."""
    return {
        "domain": created["domain"],
        "name": "main",
        "team_did_key": created["main_certificate"]["team_did_key"],
        "certificate_id": certificate_id,
        "member_did_key": key,
        "member_did_aw": person,
        "alias": "bob",
        "identity_scope": "global",
    }


def check_delivered(
    answer: dict, exit_code: int, recipient: str, recipient_key: str
) -> str:
    """A `mail send` with no unlock: delivered to RECIPIENT, its did:aw, and its did:key, with exactly the specified
    keys (mail_send.py:1334); the message id. An agent with no did:aw is RECIPIENT empty, and the client's answer
    leaves the field out (awid/mail.go SendMessageResponse)."""
    if (
        exit_code != 0
        or set(answer) != SENT_KEYS - (set() if recipient else {"recipient_stable_id"})
        or answer.get("status") != "delivered"
        or answer.get("recipient_stable_id", "") != recipient
        or answer.get("recipient_did") != recipient_key
        or not answer.get("message_id")
    ):
        raise Unexpected(
            f"the send exited {exit_code} with {answer}; expected delivered to {recipient or recipient_key}"
        )
    return answer["message_id"]


def check_message(answer: dict, exit_code: int, message_id: str, want: dict) -> None:
    """An inbox holding MESSAGE_ID once, under `messages`, with every field of WANT, verified
    (awid/mail.go:674-718; signing.go:39)."""
    found = [
        m
        for m in answer.get("messages") or []
        if isinstance(m, dict) and m.get("message_id") == message_id
    ]
    want = {**want, "verification_status": "verified"}
    if (
        exit_code != 0
        or len(found) != 1
        or any((found[0].get(k) or "") != v for k, v in want.items())
    ):
        raise Unexpected(
            f"the inbox exited {exit_code} with {found or answer}; expected {message_id} {want}"
        )


def check_synced(
    stdout: str, exit_code: int, team: str, message_id: str, sender: str
) -> None:
    """`aweb mail sync --json`, its stdin closed once it had shown what was looked for (exit 0), or stopped after its
    bound (143, or 137 if it had to be killed): a ready line for TEAM first, then MESSAGE_ID from SENDER, verified, and a synced line after it
    (mail_sync.go mailSyncLine); no error or withheld line."""
    try:
        lines = [json.loads(line) for line in stdout.splitlines() if line.strip()]
    except ValueError as error:
        raise Unexpected(
            f"the sync printed a line that is not JSON: {error}"
        ) from error
    kinds = [line.get("type") for line in lines]
    found = [
        index
        for index, line in enumerate(lines)
        if line.get("type") == "mail"
        and (line.get("mail") or {}).get("message_id") == message_id
    ]
    mail = lines[found[0]].get("mail") or {} if len(found) == 1 else {}
    ok = (
        exit_code in (0, 143, 137)
        and bool(lines)
        and lines[0] == {"type": "ready", "v": 1, "team": team}
        and len(found) == 1
        and "synced" in kinds[found[0] + 1 :]
        and not {"error", "withheld"} & set(kinds)
        and mail.get("from_stable_id") == sender
        and mail.get("verification_status") == "verified"
    )
    if not ok:
        raise Unexpected(
            f"the sync exited {exit_code} with the lines {kinds} and {mail}; expected ready for {team}, "
            f"{message_id} from {sender} verified, then synced"
        )


def standing_not_read_yet(stdout: str, exit_code: int) -> bool:
    """Whether a send says that nothing was sent, since the service cannot check the member now: 503 with the
    reason recipient_registry_unavailable. No other refusal is given a second try."""
    try:
        answer = json.loads(stdout)
    except ValueError:
        return False
    error = answer.get("error") if isinstance(answer, dict) else None
    return (
        exit_code != 0
        and isinstance(error, dict)
        and error.get("http_status") == 503
        and error.get("reason") == "recipient_registry_unavailable"
    )


def check_refused_send(stdout: str, exit_code: int, stderr: str) -> str:
    """A `mail send --json` after its sender's certificate was revoked: nonzero, and stdout exactly one error
    envelope saying so. Either the registry gives the sender no more standing (409), and aweb says that they were
    removed from main (mail_send.go removedSenderError); or the service refuses first, its code in reason:
    certificate_revoked, or standing_denied for the team statement's invalidation. What it said, or that reason."""
    try:
        answer = json.loads(stdout)
    except ValueError:
        answer = None
    error = answer.get("error") if isinstance(answer, dict) else None
    error = error if isinstance(error, dict) else {}
    message, reason = error.get("message") or "", error.get("reason")
    removed = re.match(
        rf"(You were|This agent was) removed from the team main:{re.escape(DOMAIN)}, ",
        message,
    )
    refused = (
        exit_code != 0
        and isinstance(answer, dict)
        and set(answer) == {"error"}
        and (
            (error.get("http_status") == 409 and removed)
            or reason == CERTIFICATE_REVOKED
            or (reason == "standing_denied" and TEAM_INVALIDATED in message)
        )
    )
    if not refused:
        raise Unexpected(
            f"the removed member's send exited {exit_code} with {stdout.strip()[:400]!r} "
            f"{stderr.strip()[:400]!r}; expected its revocation's refusal"
        )
    return reason or removed.group(1)


def screened(text: str, lines: int = WAKE_LOG_LINES) -> str:
    """The last LINES of a log, with any long token-like run replaced: kept as evidence, never a secret."""
    kept = text.splitlines()[-lines:]
    return "".join(SECRET_LIKE.sub("[screened]", line) + "\n" for line in kept)


def key_holder_fields(status) -> dict:
    """What of `aweb wake status --json`'s key_holder is kept as evidence: its teams, whether it holds none, and
    its last error screened (aweb wake/status.go KeyHolderStatus)."""
    holder = status.get("key_holder") if isinstance(status, dict) else None
    holder = holder if isinstance(holder, dict) else {}
    return {
        "teams": [
            {"team_id": str(t.get("team_id")), "registry": str(t.get("registry"))}
            for t in holder.get("teams") or []
            if isinstance(t, dict)
        ],
        "none": holder.get("none") is True,
        "last_error": screened(str(holder["last_error"]), 1).strip()
        if holder.get("last_error")
        else None,
    }


def check_key_holder(fields: dict, team: str, registry: str) -> None:
    """The founder's running wake service, as key_holder_fields keeps it: its key holder holds TEAM's key, read at
    REGISTRY, and has logged no failure."""
    teams = [(t["team_id"], t["registry"]) for t in fields["teams"]]
    if (team, registry) not in teams or fields["last_error"]:
        raise Unexpected(
            f"the founder's key holder reports {fields}; expected it to hold {team} at {registry}, with no error"
        )


def check_founder_joined(
    answer: dict, exit_code: int, stderr: str, created: dict
) -> None:
    """J1: the selected founder, with no terminal, is already joined to her original admin membership, and her
    signature is described on stderr (aweb team_invite.go:76-85, 395-428; human_session.go:197-214)."""
    want = {
        "status": "already_joined",
        "team_id": f"admin:{created['domain']}",
        "alias": "founder",
        "certificate_id": created["admin_certificate"]["certificate_id"],
        "member_did_aw": created["founder_id"],
        "member_did_key": created["founder_key"],
        "member_domain": created["domain"],
        "membership": "active",
        # The founding's teams are served, so joining one connects to it.
        "connected": True,
    }
    described = stderr.startswith(f"Signing as {created['founder_id']}: ")
    if exit_code != 0 or answer != want or not described:
        raise Unexpected(
            f"the founder's join exited {exit_code} with {answer} (signature described: {described}); "
            f"expected {want}"
        )


def check_retained_other(answer: dict, first: dict) -> None:
    """J2: the second founding keeps the first founder selected, and says so (aweb personlocal person.go:125-154,
    orgcreate.go:702-715): selection {status retained_other, the first founder's did:aw and domain, an actionable
    message naming aweb auth select}, repeated in the answer's message, with no path."""
    selection = answer.get("selection")
    ok = (
        isinstance(selection, dict)
        and set(selection) == {"status", "did_aw", "domain", "message"}
        and selection["status"] == "retained_other"
        and selection["did_aw"] == first["founder_id"]
        and selection["domain"] == first["domain"]
        and "aweb auth select" in selection["message"]
        and selection["message"] in answer.get("message", "")
    )
    if not ok:
        raise Unexpected(
            f"the second founding's selection is {selection} with message {answer.get('message')!r}; "
            f"expected the first founder {first['founder_id']} retained"
        )


def check_human_prepared(answer: dict, exit_code: int, domain: str) -> tuple[str, str]:
    """`id human init --domain X`: a new person prepared in X; their did:aw and did:key (aweb id_human.go:110)."""
    if (
        exit_code != 0
        or answer.get("status") != "prepared"
        or answer.get("domain") != domain
        or not str(answer.get("id", "")).startswith("did:aw:")
        or not str(answer.get("did_key", "")).startswith("did:key:")
    ):
        raise Unexpected(
            f"the person's init exited {exit_code} with {answer}; expected prepared in {domain}"
        )
    return answer["id"], answer["did_key"]


def check_parent_request(
    answer: dict, exit_code: int, person: str, invitation_id: str, kind: str = "human"
) -> tuple[str, str]:
    """`id parent request`: a KIND request (a person's, unless named) for PERSON under INVITATION_ID; its id and
    fingerprint."""
    if (
        exit_code != 0
        or answer.get("id") != person
        or answer.get("kind") != kind
        or answer.get("invitation_id") != invitation_id
        or not answer.get("request_id")
        or not answer.get("fingerprint")
    ):
        raise Unexpected(
            f"the parent request exited {exit_code} with {answer}; expected {person}'s request under "
            f"{invitation_id}"
        )
    return answer["request_id"], answer["fingerprint"]


def check_received(answer: dict, exit_code: int, request: tuple[str, str]) -> None:
    """The root's `receive`: the same request id and the same fingerprint the person was shown, compared before
    the root's approval answers its fingerprint prompt."""
    if (
        exit_code != 0
        or (answer.get("request_id"), answer.get("fingerprint")) != request
    ):
        raise Unexpected(
            f"the root received {answer} (exit {exit_code}); the person's request is {request}"
        )


def check_imported(answer: dict, exit_code: int, request_id: str, person: str) -> None:
    """`id parent import`: the person registered from the approved response (aweb id_exchange_registered.go:84)."""
    if (
        exit_code != 0
        or answer.get("request_id") != request_id
        or answer.get("id") != person
        or answer.get("registration") != "registered"
        or not answer.get("registered_at")
    ):
        raise Unexpected(
            f"the import exited {exit_code} with {answer}; expected {person} registered"
        )


def check_machine_created(
    answer: dict, exit_code: int, home: str, registry: str
) -> str:
    """`id create --no-address`: the machine's own did:aw, registered at REGISTRY, in HOME
    (aweb id_create_unaddressed.go); that did:aw."""
    if (
        exit_code != 0
        or answer.get("status") != "created"
        or answer.get("identity_home") != home
        or answer.get("registry_url") != registry
        or not str(answer.get("did_aw", "")).startswith("did:aw:")
        or not str(answer.get("did_key", "")).startswith("did:key:")
    ):
        raise Unexpected(
            f"the machine's create exited {exit_code} with {answer}; expected created in {home} at {registry}"
        )
    return answer["did_aw"]


def check_machine_invited(
    answer: dict, exit_code: int, person: str, domain: str
) -> str:
    """A person's `id child invite --kind agent --subject-id`: an invitation for their machine with PERSON as its
    parent, in DOMAIN (aweb id_exchange.go idChildInviteOutput); its id."""
    if (
        exit_code != 0
        or answer.get("kind") != "agent"
        or answer.get("domain") != domain
        or answer.get("parent") != {"kind": "identity", "id": person}
        or not answer.get("invitation_id")
    ):
        raise Unexpected(
            f"the person's machine invitation exited {exit_code} with {answer}; expected {person}'s in {domain}"
        )
    return answer["invitation_id"]


def check_person_joined(
    answer: dict,
    exit_code: int,
    stderr: str,
    status: str,
    person: str,
    key: str,
    domain: str,
    certificate_id: str,
    team: str = f"admin:{DOMAIN}",
    alias: str = "bob",
    selected: bool = False,
) -> None:
    """An outside person's `team join` to TEAM (admin:awebai.org unless named) with the invitation issued to them: STATUS (joined, then
    already_joined), ALIAS, their own keys and namespace, the invited certificate, active, and their signature
    described on a line of the terminal they answered at (STDERR: that terminal's transcript, which also holds the
    unlock prompt's preamble). The SELECTED person signs with no prompt, and is told so once."""
    want = {
        "status": status,
        "team_id": team,
        "alias": alias,
        "certificate_id": certificate_id,
        "member_did_aw": person,
        "member_did_key": key,
        "member_domain": domain,
        "membership": "active",
        # The founding's teams are served, so joining one connects to it.
        "connected": True,
    }
    described = any(
        line.startswith(
            f"Signing as {person}: "
            if selected
            else f"Sign as {person} to signature 1: "
        )
        for line in stderr.splitlines()
    )
    if exit_code != 0 or answer != want or not described:
        raise Unexpected(
            f"the person's join exited {exit_code} with {answer} (signature described: {described}); "
            f"expected {want}"
        )


def check_invited(
    answer: dict,
    exit_code: int,
    person: str,
    key: str,
    domain: str,
    team: str = f"admin:{DOMAIN}",
    alias: str = "bob",
) -> str:
    """The founder home's `team invite` of an outside person into TEAM (admin:awebai.org unless named) (aweb team_invite.go
    teamInviteOutput): invited, with ALIAS, the person's own did:aw, did:key and namespace, a certificate id and an
    invitation; that certificate id."""
    ok = (
        exit_code == 0
        and answer.get("status") == "invited"
        and answer.get("team_id") == team
        and answer.get("alias") == alias
        and answer.get("member_did_aw") == person
        and answer.get("member_did_key") == key
        and answer.get("member_domain") == domain
        and bool(answer.get("certificate_id"))
        and str(answer.get("invitation", "")).startswith(INVITATION_PREFIX)
    )
    if not ok:
        raise Unexpected(
            f"the invite exited {exit_code} with {answer}; expected {person} of {domain} invited as {alias}"
        )
    return answer["certificate_id"]


def check_coded_refusal(stdout: str, exit_code: int, stderr: str, code: str) -> None:
    """A coded refusal under --json, as the installed aweb gives it: exit 2, stdout exactly one line holding only
    {"error": {"code": CODE, "message": …}}, and nothing on stderr (so nothing was signed)."""
    lines = stdout.splitlines()
    try:
        answer = json.loads(lines[0]) if len(lines) == 1 else None
    except ValueError:
        answer = None
    error = (
        answer.get("error")
        if isinstance(answer, dict) and set(answer) == {"error"}
        else None
    )
    if (
        exit_code != 2
        or stderr
        or not isinstance(error, dict)
        or error.get("code") != code
    ):
        raise Unexpected(
            f"expected the refusal {code} (exit 2, one error object, empty stderr); got exit "
            f"{exit_code}, stdout {stdout!r}, stderr {stderr!r}"
        )


CUSTODY_NOT_PRIVATE = (
    "custody_not_private: Founder custody must be accessible only to its owner; fix the selected "
    "file or directory permissions."
)


def check_selected_custody_refused(
    stdout: str, exit_code: int, stderr: str, founder: str
) -> None:
    """J1's neighbour: with the selected founder's custody made non-private, the same join refuses through the
    selected custody with custody_not_private, and never reaches the keychain or a terminal (aweb 43f9beac
    person_custody.go:77-79, localcustody/path.go:29-30). An uncoded command error, as the installed aweb reports
    it (errors.go reportCLIError, main.go): exit 2, stdout one {"error": {"code": "error", "message": M}}, and M on
    stderr; nothing signed."""
    lines = stdout.splitlines()
    try:
        answer = json.loads(lines[0]) if len(lines) == 1 else None
    except ValueError:
        answer = None
    error = (
        answer.get("error")
        if isinstance(answer, dict) and set(answer) == {"error"}
        else None
    )
    message = error.get("message", "") if isinstance(error, dict) else ""
    ok = (
        exit_code == 2
        and isinstance(error, dict)
        and error.get("code") == "error"
        and message.startswith(
            f"--human signs as {founder} through the selected custody: "
        )
        and message.endswith(CUSTODY_NOT_PRIVATE)
        and "no terminal" not in message
        and stderr.strip() == message
    )
    if not ok:
        raise Unexpected(
            f"expected the selected custody's custody_not_private refusal for {founder} (exit 2); got "
            f"exit {exit_code}, stdout {stdout!r}, stderr {stderr!r}"
        )


def person_row(
    created: dict, certificate_id: str, person: str, key: str, domain: str = DOMAIN
) -> dict:
    """DOMAIN's admin team's unrevoked certificate row for the joined outside person: a person's certificate is
    global."""
    return {
        "domain": domain,
        "name": "admin",
        "team_did_key": created["admin_certificate"]["team_did_key"],
        "certificate_id": certificate_id,
        "member_did_key": key,
        "member_did_aw": person,
        "alias": "bob",
        "identity_scope": "global",
    }


def offered_by_crew_too(definition: str) -> str:
    """DEFINITION, the aweb-org.yaml `aweb org create` writes (orgcreate.Definition), with a team crew that offers
    the first soul, as main does."""
    main = f"\n  main: {{souls: [{FIRST_SOUL}]}}\n"
    if definition.count(main) != 1:
        raise Unexpected(f"aweb-org.yaml has no one {main!r}: {definition!r}")
    return definition.replace(main, f"{main}  crew: {{souls: [{FIRST_SOUL}]}}\n")


def check_spawn_refused(stdout: str, exit_code: int, stderr: str, code: str) -> None:
    """`aweb spawn --json` refused with CODE: exit nonzero, its one JSON answer not ok."""
    try:
        answer = json.loads(stdout)
    except ValueError:
        answer = None
    error = answer.get("error") if isinstance(answer, dict) else None
    if (
        exit_code == 0
        or not isinstance(error, dict)
        or answer.get("ok") is not False
        or error.get("code") != code
    ):
        raise Unexpected(
            f"the start exited {exit_code} with {stdout.strip()[-600:]!r} {stderr.strip()[-600:]!r}; "
            f"expected it refused with {code}"
        )


def check_answers_to(answer: dict, exit_code: int, person: str) -> None:
    """`who` of an agent's identity home: its nearest human is PERSON."""
    if (
        exit_code != 0
        or answer.get("outcome") != "nearest_human"
        or answer.get("human_id") != person
    ):
        raise Unexpected(
            f"the agent's who exited {exit_code} with {answer}; expected it to answer to {person}"
        )


def check_machine_added(answer: dict, person: str) -> None:
    """`aweb machine add`: this machine, which nobody had added, is now PERSON's (aweb machine_add.go)."""
    if (
        answer.get("status") != "added"
        or answer.get("human_id") != person
        or not str(answer.get("did_aw", "")).startswith("did:aw:")
    ):
        raise Unexpected(
            f"machine add answered {answer}; expected it added by {person}"
        )


def check_machine_added_unmanaged(exit_code: int, answer: dict, code: str) -> None:
    """`aweb machine add` where the background service cannot run (aweb machine_add.go serviceNotRunning): the
    machine is added and the command exits 1, its --json error envelope carrying CODE. Anything else, another
    code or exit included, is a failure."""
    error = answer.get("error") if isinstance(answer, dict) else None
    error = error if isinstance(error, dict) else {}
    if exit_code != 1 or set(answer) != {"error"} or error.get("code") != code:
        raise Unexpected(
            f"machine add exited {exit_code}, answered {answer}; expected exit 1 with {code}"
        )


def seat_row(created: dict, admission: dict, alias: str) -> dict:
    """The main team's unrevoked certificate row for the agent ALIAS that ADMISSION admitted: a local member, by its
    key."""
    return {
        "domain": created["domain"],
        "name": "main",
        "team_did_key": created["main_certificate"]["team_did_key"],
        "certificate_id": admission.get("certificate_id"),
        "member_did_key": admission.get("member_did_key"),
        "member_did_aw": "",
        "alias": alias,
        "identity_scope": "local",
    }


def check_local_create(answer: dict, exit_code: int, home: str) -> str:
    """`id create --local`: created, its did:key, and the home it was asked for (aweb id_create_unaddressed)."""
    if (
        exit_code != 0
        or answer.get("status") != "created"
        or not str(answer.get("did_key", "")).startswith("did:key:")
        or answer.get("identity_home") != home
    ):
        raise Unexpected(
            f"the local create exited {exit_code} with {answer}; expected created at {home}"
        )
    return answer["did_key"]


def check_added(answer: dict, exit_code: int, member: str) -> str:
    """`id team add-member --did`: the member admitted to the admin team with its certificate's id."""
    if (
        exit_code != 0
        or answer.get("status") != "added"
        or answer.get("member") != member
        or answer.get("team_id") != f"admin:{DOMAIN}"
        or not answer.get("certificate_id")
    ):
        raise Unexpected(
            f"the admission exited {exit_code} with {answer}; expected {member} added to admin:{DOMAIN}"
        )
    return answer["certificate_id"]


def check_revoked(
    answer: dict, exit_code: int, certificate_id: str, team: str = f"admin:{DOMAIN}"
) -> None:
    """`id team remove-member --cert-id`: exactly that certificate revoked in TEAM, the admin team unless named."""
    if (
        exit_code != 0
        or answer.get("status") != "revoked"
        or answer.get("team_id") != team
        or answer.get("certificate_id") != certificate_id
    ):
        raise Unexpected(
            f"the revocation exited {exit_code} with {answer}; expected {certificate_id} revoked"
        )


def check_loss(lines: list, target: tuple[str, str]) -> None:
    seen = [
        (line.get("method"), line.get("path"), line.get("status")) for line in lines
    ]
    if len(seen) != 1 or seen[0][:2] != target or not 200 <= int(seen[0][2] or 0) < 300:
        raise Unexpected(
            f"the loss record is {seen}; expected one 2xx answer to {target} lost"
        )


# Case k's judges, from AW Tests' shapes at 21c5c074 (f0f4a64f): Bob's message (K5) and the founder's inbox (K6).
SENT_KEYS = {
    "conversation_id",
    "delivered_at",
    "message_id",
    "recipient_did",
    "recipient_stable_id",
    "status",
}


def signatures(text: str, person: str) -> int:
    """The "Sign as" lines of one command (human_session.go:120-170): numbered from 1 with no gap, each naming
    PERSON; their count, at least one."""
    numbers = []
    for match in re.finditer(r"^Sign as (\S+) to signature (\d+): ", text, re.M):
        if match.group(1) != person:
            raise Unexpected(f"a signature names {match.group(1)}, not {person}")
        numbers.append(int(match.group(2)))
    if not numbers or numbers != list(range(1, len(numbers) + 1)):
        raise Unexpected(f"{person}'s signatures are numbered {numbers}, not 1..n")
    return len(numbers)


def check_told(text: str, line: str) -> None:
    """A command whose person types no passphrase says once, on a line starting LINE, what it does and as whom,
    and describes no signature."""
    told = [x for x in text.splitlines() if re.match(r"(Sign|Signing|Reading) as ", x)]
    if len(told) != 1 or not told[0].startswith(line):
        raise Unexpected(
            f"the command said {told}; expected one line starting {line!r}"
        )


def check_unlocks(text: str, person: str, want: int) -> None:
    """Exactly WANT unlock prompts for PERSON: one per keychain command, none for the founder's custody."""
    seen = len(re.findall(rf"^Unlock human {re.escape(person)} for ", text, re.M))
    if seen != want:
        raise Unexpected(f"{person} was asked to unlock {seen} times; expected {want}")


def check_sent(
    answer: dict,
    exit_code: int,
    text: str,
    sender: str,
    recipient: str,
    recipient_key: str,
) -> str:
    """K5 `mail send --human`: delivered to RECIPIENT and its did:key with exactly the specified keys
    (mail_send.py:1334), after one unlock and at least two signatures (the roster read and the message); the
    message id."""
    if (
        exit_code != 0
        or set(answer) != SENT_KEYS
        or answer.get("status") != "delivered"
        or answer.get("recipient_stable_id") != recipient
        or answer.get("recipient_did") != recipient_key
        or not answer.get("message_id")
    ):
        raise Unexpected(
            f"the send exited {exit_code} with {answer}; expected delivered to {recipient}"
        )
    check_unlocks(text, sender, 1)
    if signatures(text, sender) < 2:
        raise Unexpected("the send described fewer than two signatures")
    return answer["message_id"]


def check_inbox(
    answer: dict,
    exit_code: int,
    text: str,
    message_id: str,
    sender: str,
    sender_key: str,
    reader: str,
) -> None:
    """K6 `mail inbox --human`: Bob's message under `messages`, from bob with his ids, Hello / From Bob, verified
    (awid/mail.go:674-718; signing.go:39). The founder's custody is proved by exit 0 with no terminal, where
    any keychain refuses; the zero unlock prompts in stderr are a second sign."""
    found = [
        m
        for m in answer.get("messages") or []
        if isinstance(m, dict) and m.get("message_id") == message_id
    ]
    want = {
        "from_alias": "bob",
        "from_stable_id": sender,
        "from_did": sender_key,
        "body": "From Bob",
        "subject": "Hello",
        "verification_status": "verified",
    }
    if (
        exit_code != 0
        or len(found) != 1
        or any(found[0].get(k) != v for k, v in want.items())
    ):
        raise Unexpected(
            f"the inbox exited {exit_code} with {found or answer}; expected {message_id} {want}"
        )
    check_unlocks(text, reader, 0)
    check_told(text, "Reading as founder in ")


CASES = {
    "w1": {"origin": DEFAULT_ORIGIN, "loss": None},
    "w2": {"origin": DEFAULT_ORIGIN, "loss": None},
    "w3": {"origin": DEFAULT_ORIGIN, "loss": None},
    "w4": {"origin": SELF_HOSTED_ORIGIN, "loss": None},
    "l1": {
        "origin": DEFAULT_ORIGIN,
        "loss": ("POST", "/v1/namespaces"),
        "chain": False,
    },
    "l2": {"origin": DEFAULT_ORIGIN, "loss": ("POST", "/v1/did"), "chain": True},
    "l3": {
        "origin": DEFAULT_ORIGIN,
        "loss": ("POST", "/v1/id-certificates/register"),
        "chain": True,
    },
    "l4": {
        "origin": DEFAULT_ORIGIN,
        "loss": ("POST", f"/v1/namespaces/{DOMAIN}/teams"),
        "chain": True,
    },
    "l5": {
        "origin": DEFAULT_ORIGIN,
        "loss": ("POST", f"/v1/namespaces/{DOMAIN}/teams/admin/certificates"),
        "chain": True,
    },
    "l7": {
        "origin": DEFAULT_ORIGIN,
        "loss": ("POST", f"/v1/namespaces/{DOMAIN}/teams/main/certificates"),
        "chain": True,
    },
    "l6": {
        "origin": DEFAULT_ORIGIN,
        "loss": ("PATCH", f"/v1/namespaces/{DOMAIN}"),
        "chain": True,
    },
    "j": {"origin": DEFAULT_ORIGIN, "loss": None, "namespaces": JOINED_NAMESPACES},
    # Bob's self-hosted verified-email enrolment (mailbox_case.py), in a world with case m's services in
    # alice-org.test (founder_world FOUNDER_SERVICES); its operator image is FOUNDER_OPERATOR_IMAGE, by id.
    "m": {
        "origin": DEFAULT_ORIGIN,
        "loss": None,
        "namespaces": ["awebai.org", "alice-org.test"],
        "services": "alice-org.test",
    },
    # AW Tests' case K (98820934) at 21c5c074: D1 founded, J1, J3's Bob joined, Bob's message and the founder's
    # inbox.
    "k": {
        "origin": DEFAULT_ORIGIN,
        "loss": None,
        "namespaces": [DOMAIN, PERSON_DOMAIN],
    },
    # The founder starts a team agent on her own computer, from the directory `aweb org create` wrote, with nothing
    # set by hand: `aweb spawn` (framework lib/seat-settings.mjs), its refusals first.
    "s": {
        "origin": DEFAULT_ORIGIN,
        "loss": None,
        "namespaces": [DOMAIN, SECOND_DOMAIN],
    },
    # AW Tests' case (a) (b0b1072d) at 6817858d: j's D1, J1 and J3, then the same Bob, with the same ID and key,
    # invited into and joining a second organisation's admin team; both rosters read back.
    "a": {
        "origin": DEFAULT_ORIGIN,
        "loss": None,
        "namespaces": [DOMAIN, PERSON_DOMAIN, SECOND_DOMAIN],
    },
    # AW Tests' case (c) (7cdffb73, revised d631757b) at 6817858d: Bob's ID issued by alice-org.test's key holder
    # from the code mailed to him (case m's issuance, Registry Proof 28e78681), his join refused with an invitation
    # that is not his, then the same ID invited into and joining admin:awebai.org.
    "c": {
        "origin": DEFAULT_ORIGIN,
        "loss": None,
        "namespaces": ["awebai.org", "alice-org.test"],
        "services": "alice-org.test",
    },
    # Your own servers, with a colleague (aweb-adyx.43): the world's registry is the organisation's own, and its
    # server the organisation's; the colleague's ID is in their own namespace at the same registry. A colleague
    # whose ID is at another registry is the manual case ox (scripts/e2e/manual/own_servers_colleague.md): the
    # organisation's server reads that ID at the registry the colleague's domain names, and a
    # DNS-selected registry must be on a public address (awid registry_transport.py, RegistryOverrideTransport),
    # which no registry in this world is.
    "o": {
        "origin": SELF_HOSTED_ORIGIN,
        "loss": None,
        "namespaces": [DOMAIN, SECOND_DOMAIN],
        "member_standing": True,
    },
    # Manual, never a gate lane (installed_cases.REQUIRED_CASES does not name it): your own servers, with a colleague
    # whose ID is at aweb.ai's live registry (scripts/e2e/manual/own_servers_colleague.md). The world forwards the
    # names it does not serve, so its server reads the colleague's ID where their domain says, over public DNS and
    # TLS, under its production policy. This journey makes the founder's half; the colleague's is typed by hand.
    "ox": {
        "origin": SELF_HOSTED_ORIGIN,
        "loss": None,
        "namespaces": [DOMAIN],
        "member_standing": True,
        "forward_dns": True,
        "manual": True,
    },
}
# Where the manual case's colleague lives in the CLI container: their own home, which is kept until the proof is
# closed.
MANUAL_COLLEAGUE_HOME = "/w/colleague"


class Journey:
    def __init__(
        self,
        work: Path,
        case: str,
        archive: Path,
        installer: Path,
        receipt: Path,
        read: Path,
    ):
        self.work, self.case, self.archive, self.installer, self.read = (
            work,
            case,
            archive,
            installer,
            read,
        )
        built = json.loads(receipt.read_text(encoding="utf-8"))
        self.bundle_sha256, self.executable_sha256 = (
            built["framework"]["bundle_sha256"],
            built["executable_sha256"],
        )
        self.version, self.revision = (
            built["version"],
            built["framework"]["source_revision"],
        )
        self.origin = CASES[case]["origin"]
        self.state = json.loads((work / "state.json").read_text(encoding="utf-8"))
        if self.state["origin"] != self.origin:
            raise Unexpected(
                f"the world serves {self.state['origin']}, not {self.origin}"
            )
        namespaces = CASES[case].get("namespaces", [DOMAIN])
        if self.state.get("namespaces", [DOMAIN]) != namespaces:
            raise Unexpected(
                f"the world serves the namespaces {self.state.get('namespaces')}, not {namespaces}"
            )
        if bool(self.state.get("forward_dns")) != bool(CASES[case].get("forward_dns")):
            raise Unexpected(
                f"the world forwards DNS: {bool(self.state.get('forward_dns'))}, not {bool(CASES[case].get('forward_dns'))}"
            )
        self.calls = work / "calls"
        self.calls.mkdir()
        self.fs = work / "fs"
        self.fs.mkdir(mode=0o700)
        (self.fs / "cwd").mkdir(mode=0o700)
        # The CLI user's own private home, as a customer's is: the CLI's per-user state (person store, config) lives
        # under it, never under the shared /tmp.
        (self.fs / "user").mkdir(mode=0o700)
        self.step = 0
        self.cli = f"{self.state['project']}-cli"
        self.user = f"{os.getuid()}:{os.getgid()}"
        self.person_image = os.environ.get(PERSON_IMAGE_ENV, "")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", self.person_image):
            raise Unexpected(
                f"{PERSON_IMAGE_ENV} {self.person_image!r} is not one image id"
            )

    def network(self) -> list[str]:
        return [
            "--platform",
            "linux/amd64",
            "--network",
            self.state["network"],
            "--dns",
            self.state["dns_ip"],
            "-e",
            "SSL_CERT_FILE=/b7/ca.pem",
            # Node reads only its own: aweb's message channel runs on it.
            "-e",
            "NODE_EXTRA_CA_CERTS=/b7/ca.pem",
            # A forwarding world reaches the live service too: Go adds every file in SSL_CERT_DIR to SSL_CERT_FILE's,
            # so the image's public roots join the world's CA (Node already adds NODE_EXTRA_CA_CERTS to its own).
            *(
                ["-e", "SSL_CERT_DIR=/etc/ssl/certs"]
                if self.state.get("forward_dns")
                else []
            ),
            "-v",
            f"{self.state['ca_pem']}:/b7/ca.pem:ro",
            "--user",
            self.user,
        ]

    def call(
        self,
        name: str,
        argv: list[str],
        stdin: str | None = None,
        binary: bool = False,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess:
        """One numbered call: its argv kept before it starts, then its exit and output. A call that cannot be
        created ("did not launch"), gives no answer within CALL_TIMEOUT (killed, its output so far kept), or whose
        result cannot be collected after it started (an I/O error) stops the journey, the last two with their
        completion unknown; it is never repeated. STDIN, when given, is written to the call's stdin, then closed;
        otherwise stdin is closed from the start. A BINARY call's stdout is returned as bytes and kept only as its
        sha256 and length, whole or partial; its stderr is kept as text. TIMEOUT bounds a call made inside another
        bounded one (case m's terminal answers) by what is left of that one's budget."""
        timeout = CALL_TIMEOUT if timeout is None else timeout
        self.step += 1
        stem = self.calls / f"{self.step:02d}-{name}"
        stem.with_suffix(".argv.json").write_text(
            json.dumps(argv) + "\n", encoding="utf-8"
        )

        def keep(stdout, stderr) -> None:
            if binary:
                stdout = stdout or b""
                kept = f"sha256 {hashlib.sha256(stdout).hexdigest()} length {len(stdout)}\n"
                stderr = (stderr or b"").decode("utf-8", errors="replace")
            else:
                kept = stdout or ""
            stem.with_suffix(".stdout").write_text(kept, encoding="utf-8")
            stem.with_suffix(".stderr").write_text(stderr or "", encoding="utf-8")

        try:
            child = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=not binary,
            )
        except OSError as error:
            stem.with_suffix(".exit").write_text(
                f"launch error: {error}\n", encoding="utf-8"
            )
            raise Unexpected(f"{name}: did not launch: {error}") from error
        try:
            stdout, stderr = child.communicate(input=stdin, timeout=timeout)
        except subprocess.TimeoutExpired as late:
            child.kill()
            stdout, stderr = child.communicate()
            keep(stdout, stderr)
            stem.with_suffix(".exit").write_text(
                f"timeout after {timeout} s\n", encoding="utf-8"
            )
            raise Unexpected(
                f"{name}: no answer within {timeout} s, its remote completion unknown; "
                f"see {stem.name}"
            ) from late
        except OSError as error:
            # Started, then its result could not be collected: what it did is unknown. The child is still ours:
            # killed, reaped and its pipes closed, each bounded, keeping whatever output can still be read; a
            # failure there leaves the original error as the verdict.
            stdout = stderr = None
            try:
                child.kill()
                stdout, stderr = child.communicate(timeout=30)
            except (OSError, subprocess.TimeoutExpired):
                pass
            finally:
                for pipe in (child.stdout, child.stderr):
                    try:
                        pipe.close()
                    except OSError:
                        pass
                try:
                    child.wait(timeout=30)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            keep(stdout, stderr)
            stem.with_suffix(".exit").write_text(
                f"I/O error after start: {error}\n", encoding="utf-8"
            )
            raise Unexpected(
                f"{name}: an I/O error after it started, its completion unknown: {error}"
            ) from error
        result = subprocess.CompletedProcess(argv, child.returncode, stdout, stderr)
        keep(stdout, stderr)
        stem.with_suffix(".exit").write_text(f"{result.returncode}\n", encoding="utf-8")
        return result

    def start(self) -> None:
        argv = [
            "docker",
            "run",
            "-d",
            "--pull",
            "never",
            "--name",
            self.cli,
            "--label",
            f"aweb.installed.project={self.state['project']}",
            *self.network(),
            "-e",
            "HOME=/w/user",
            "-e",
            f"PATH={INSTALLED}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "-v",
            f"{self.archive}:/pair/archive.tar.gz:ro",
            "-v",
            f"{self.installer}:/pair/aweb-release-pair:ro",
            "-v",
            f"{self.fs}:/w",
            "--workdir",
            "/w/cwd",
            "--entrypoint",
            "sleep",
            self.machine_image
            if self.case in ("s", "o", "ox")
            else self.state["image"],
            "infinity",
        ]
        result = self.call("cli-start", argv)
        if result.returncode:
            raise Unexpected(
                f"the CLI container did not start: {result.stderr.strip()}"
            )
        # The customer's install: the pinned archive through its own installer, kept only when its framework
        # digests to the receipt's bundle; then the aweb on PATH must be that installed one, with the receipt's bytes.
        result = self.call(
            "install",
            [
                "docker",
                "exec",
                self.cli,
                "/pair/aweb-release-pair",
                "install",
                "/pair/archive.tar.gz",
                INSTALLED,
                self.bundle_sha256,
            ],
        )
        if result.returncode:
            raise Unexpected(
                f"the release pair did not install: {result.stderr.strip()}"
            )
        result = self.call(
            "installed",
            [
                "docker",
                "exec",
                self.cli,
                "sh",
                "-c",
                f'command -v {CLI} && sha256sum "$(command -v {CLI})"',
            ],
        )
        check_installed(result.stdout, result.returncode, self.executable_sha256)
        # And the installed aweb says what it is, as a fresh user checks it before anything else.
        result = self.call(
            "installed-version", ["docker", "exec", self.cli, CLI, "version", "--json"]
        )
        check_version(result.stdout, result.returncode, self.version, self.revision)

    def aw_call(
        self,
        name: str,
        argv: list[str],
        expect: Expect,
        registry: str,
        env=(),
        domain: str = DOMAIN,
        cwd: str = "/w/cwd",
    ) -> dict:
        command = [
            "docker",
            "exec",
            "-w",
            cwd,
            *(a for k in env for a in ("-e", k)),
            self.cli,
            *argv,
            "--json",
        ]
        result = self.call(name, command)
        try:
            answer = json.loads(result.stdout)
        except ValueError as error:
            raise Unexpected(
                f"{name}: exit {result.returncode}, stdout is not one JSON answer: {error}"
            ) from error
        check_answer(answer, result.returncode, expect, registry, domain)
        return answer

    def reader(self, name: str, answer: dict, mode: str, domain: str = DOMAIN) -> None:
        expected = self.calls / f"{self.step + 1:02d}-{name}.expect.json"
        expected.write_text(json.dumps(answer) + "\n", encoding="utf-8")
        argv = [
            "docker",
            "run",
            "--rm",
            "--pull",
            "never",
            "--label",
            f"aweb.installed.project={self.state['project']}",
            *self.network(),
            "-v",
            f"{self.read}:/usr/local/bin/founder-read:ro",
            "-v",
            f"{expected}:/expect.json:ro",
            "--entrypoint",
            "founder-read",
            self.state["image"],
            "--expect",
            "/expect.json",
            *(["--absent"] if mode == "absent" else []),
        ]
        result = self.call(name, argv)
        try:
            verdict = json.loads(result.stdout) if result.stdout.strip() else None
        except ValueError:
            verdict = None
        check_reader(verdict, result.returncode, answer, mode, result.stderr, domain)

    def world(self, name: str, *args: str) -> subprocess.CompletedProcess:
        """One change to the held world (installed_world.py's command line), as one recorded call."""
        argv = [sys.executable, str(WORLD), *args]
        result = self.call(name, argv)
        if result.returncode:
            raise Unexpected(
                f"{name}: installed_world {args[0]} exited {result.returncode}: {result.stderr.strip()}"
            )
        return result

    def publish(self, answer: dict) -> None:
        self.world(
            "publish",
            "publish",
            str(self.work),
            answer["dns"]["name"],
            answer["dns"]["value"],
        )

    def roster(
        self,
        answer: dict,
        others=(),
        original: bool = True,
        domain: str = DOMAIN,
        agents=(),
    ) -> None:
        """The organisation's two teams: its admin team has its founder (unless revoked there) and OTHERS, and main
        has its founder and AGENTS."""
        for team, founder, rest in (
            ("admin", original, others),
            ("main", True, agents),
        ):
            out = self.calls / f"{self.step + 1:02d}-roster-{team}.json"
            self.world(
                f"roster-{team}", "roster", str(self.work), domain, team, str(out)
            )
            rows = json.loads(out.read_text(encoding="utf-8"))
            check_roster(rows, answer, rest, founder, domain, team)

    def native(self, name: str, argv: list[str]) -> tuple[dict, int]:
        """A native call other than org prepare/create: its one JSON answer and exit, judged by the caller."""
        result = self.call(name, ["docker", "exec", "-w", "/w/cwd", self.cli, *argv])
        try:
            return json.loads(result.stdout), result.returncode
        except ValueError as error:
            raise Unexpected(
                f"{name}: exit {result.returncode}, stdout is not one JSON answer: {error}"
            ) from error

    def give_team_key(self, source: str, home: str) -> None:
        """The disposable admin key copied for its own test holder: HOME/team-keys/DOMAIN/admin.key, 0600 under
        0700 directories, never a link, its bytes never logged. Kept as its own numbered step."""
        self.step += 1
        stem = self.calls / f"{self.step:02d}-give-team-key"
        stem.with_suffix(".argv.json").write_text(
            json.dumps(["copy", source, f"{home}/team-keys/{DOMAIN}/admin.key"]) + "\n",
            encoding="utf-8",
        )
        target_dir = self.fs / home.removeprefix("/w/") / "team-keys" / DOMAIN
        for directory in (target_dir.parent.parent, target_dir.parent, target_dir):
            directory.mkdir(mode=0o700, exist_ok=True)
        data = (self.fs / source.removeprefix("/w/")).read_bytes()
        descriptor = os.open(
            target_dir / "admin.key", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
        with os.fdopen(descriptor, "wb") as file:
            file.write(data)
        stem.with_suffix(".exit").write_text("0\n", encoding="utf-8")

    def prepare(
        self,
        home: str,
        registry: str = DEFAULT_ORIGIN,
        name: str = "prepare",
        domain: str = DOMAIN,
        cwd: str = "/w/cwd",
        env=(),
    ) -> dict:
        argv = [
            CLI,
            "org",
            "prepare",
            "--root-domain",
            domain,
            "--home",
            f"/w/homes/{home}",
            # The account the container runs as is nobody's.
            "--member-name",
            "founder",
        ]
        if registry != DEFAULT_ORIGIN:
            argv += ["--registry", registry]
        return self.aw_call(
            name,
            argv,
            Expect(0, "pending", "dns_pending"),
            registry,
            env=env,
            domain=domain,
            cwd=cwd,
        )

    def created(
        self,
        name: str,
        argv: list[str],
        original: dict,
        fields=ORIGINAL,
        env=(),
        others=(),
    ) -> dict:
        answer = self.aw_call(
            name,
            argv,
            Expect(0, "created", "organisation_ready"),
            original["registry_url"],
            env,
        )
        check_originals(original, answer, fields)
        self.reader(f"{name}-read", answer, "current")
        self.roster(answer, others)
        return answer

    def w1(self) -> None:
        prepared = self.prepare("main")
        self.reader("prepare-read", prepared, "absent")
        finish = finish_argv(prepared, NAME)
        self.aw_call(
            "create-before-dns",
            finish,
            Expect(0, "pending", "dns_pending"),
            DEFAULT_ORIGIN,
        )
        self.reader("before-dns-read", prepared, "absent")
        self.publish(prepared)
        first = self.created("create", finish, prepared)
        again = self.created("create-again", finish, prepared)
        check_originals(first, again, ("founder_chain",))
        neighbour = self.prepare("neighbour", name="prepare-neighbour")
        if neighbour["dns"]["value"] == prepared["dns"]["value"]:
            raise Unexpected("the neighbour's TXT is the original's")
        self.world(
            "replace-neighbour",
            "replace",
            str(self.work),
            prepared["dns"]["name"],
            neighbour["dns"]["value"],
        )
        self.aw_call(
            "create-conflict",
            finish,
            Expect("nonzero", "conflict", "dns_authority_conflict"),
            DEFAULT_ORIGIN,
        )
        self.world(
            "replace-original",
            "replace",
            str(self.work),
            prepared["dns"]["name"],
            prepared["dns"]["value"],
        )
        restored = self.created("create-restored", finish, prepared)
        check_originals(first, restored, ("founder_chain",))
        # Already founded: the same controller and admin keys with another fresh subject, from a fresh home, stop
        # before registering or admitting that subject; the record and the original roster stay as they were.
        second = self.prepare("second", name="prepare-second")
        if second["founder_key"] == prepared["founder_key"]:
            raise Unexpected("the second preparation's subject is the original's")
        keys = [
            "--controller-key",
            "/w/homes/main/controller.key",
            "--founder-key",
            "/w/homes/second/founder.key",
            "--admin-key",
            "/w/homes/main/admin.key",
        ]
        self.aw_call(
            "create-already-founded",
            [
                CLI,
                "org",
                "create",
                "--root-domain",
                DOMAIN,
                NAME,
                *keys,
                "--home",
                "/w/homes/second-direct",
            ],
            Expect("nonzero", "conflict", "organisation_already_founded"),
            DEFAULT_ORIGIN,
            env=(f"AWID_REGISTRY_URL={self.origin}",),
        )
        self.reader("already-founded-read", first, "current")
        self.roster(first)
        # An ordinary later admin (a local member, not a person) under another alias, admitted with the original
        # admin key through the native held-key path; the same original rerun still completes, with two rows.
        later_home, controller = "/w/homes/later-agent", "/w/homes/later-controller"
        created, status = self.native(
            "later-create",
            [CLI, "--identity-home", later_home, "id", "create", "--local", "--json"],
        )
        later = check_local_create(created, status, later_home)
        # The admission runs from a standing home (aweb refuses any other --identity-home): a fresh local one,
        # made as the later admin's was, then given the original admin key.
        made, status = self.native(
            "controller-create",
            [CLI, "--identity-home", controller, "id", "create", "--local", "--json"],
        )
        check_local_create(made, status, controller)
        self.give_team_key("/w/homes/main/admin.key", controller)
        added, status = self.native(
            "later-admit",
            [
                CLI,
                "--identity-home",
                controller,
                "id",
                "team",
                "add-member",
                "--namespace",
                DOMAIN,
                "--team",
                "admin",
                "--did",
                later,
                "--name",
                "later-admin-agent",
                "--local",
                "--registry",
                self.origin,
                "--json",
            ],
        )
        member = {
            "domain": DOMAIN,
            "name": "admin",
            "team_did_key": first["admin_certificate"]["team_did_key"],
            "certificate_id": check_added(added, status, later),
            "member_did_key": later,
            "member_did_aw": "",
            "alias": "later-admin-agent",
            "identity_scope": "local",
        }
        self.roster(first, [member])
        grown = self.created(
            "create-after-later-admin", finish, prepared, others=[member]
        )
        check_originals(first, grown, ("founder_chain",))
        # The original founder's certificate revoked: the original rerun refuses without recreating it, the
        # reader refuses current success, and only the later member stays active.
        original_certificate = first["admin_certificate"]["certificate_id"]
        revoked, status = self.native(
            "revoke-original",
            [
                CLI,
                "--identity-home",
                controller,
                "id",
                "team",
                "remove-member",
                "--namespace",
                DOMAIN,
                "--team",
                "admin",
                "--cert-id",
                original_certificate,
                "--registry",
                self.origin,
                "--json",
            ],
        )
        check_revoked(revoked, status, original_certificate)
        self.aw_call(
            "create-after-revocation",
            finish,
            Expect("nonzero", "failed", "admin_membership_not_current"),
            DEFAULT_ORIGIN,
        )
        self.reader("after-revocation-read", first, "refused")
        self.roster(first, [member], original=False)

    def w2(self) -> None:
        source = self.prepare("source")
        self.reader("prepare-read", source, "absent")
        self.publish(source)
        keys = [
            a
            for role in ("controller", "founder", "admin")
            for a in (f"--{role}-key", f"/w/homes/source/{role}.key")
        ]
        argv = [
            CLI,
            "org",
            "create",
            "--root-domain",
            DOMAIN,
            NAME,
            *keys,
            "--founder-id",
            source["founder_id"],
            "--home",
            "/w/homes/direct",
            "--member-name",
            "founder",
            "--service",
            SERVICE,
        ]
        self.created(
            "create-direct",
            argv,
            source,
            DIRECT,
            env=(f"AWID_REGISTRY_URL={self.origin}",),
        )

    def w3(self) -> None:
        prepared = self.prepare("proof")
        self.reader("prepare-read", prepared, "absent")
        self.publish(prepared)
        finish = finish_argv(prepared, NAME)
        refused = Expect("nonzero", "pending", "proof_unavailable", proof=True)
        self.aw_call(
            "create-prove-human", [*finish, "--prove-human"], refused, DEFAULT_ORIGIN
        )
        self.reader("prove-human-read", prepared, "absent")
        self.aw_call("create-without-flag", finish, refused, DEFAULT_ORIGIN)
        self.reader("without-flag-read", prepared, "absent")

    def w4(self) -> None:
        prepared = self.prepare("self", registry=SELF_HOSTED_ORIGIN)
        self.reader("prepare-read", prepared, "absent")
        self.publish(prepared)
        self.created("create", finish_argv(prepared, NAME), prepared)

    def lost(self) -> None:
        prepared = self.prepare("main")
        self.reader("prepare-read", prepared, "absent")
        self.publish(prepared)
        finish = finish_argv(prepared, NAME)
        command = ["docker", "exec", "-w", "/w/cwd", self.cli, *finish, "--json"]
        result = self.call("create-lost", command)
        if result.returncode == 0:
            raise Unexpected(
                f"the create whose answer was lost exited 0: see {self.step:02d}-create-lost"
            )
        record = self.work / "loss" / "loss.jsonl"
        check_loss(
            [
                json.loads(line)
                for line in record.read_text(encoding="utf-8").splitlines()
            ]
            if record.exists()
            else [],
            CASES[self.case]["loss"],
        )
        completed = self.created("create-recovered", finish, prepared)
        try:
            failed = json.loads(result.stdout)
        except ValueError:
            failed = {}
        check_chain(failed, completed, CASES[self.case]["chain"])

    # The joined case (Install aafb0879, AW Tests 4e5e720b/f1d3dcb5/79b90ac9, at aweb 43f9beac).

    def adapter(self):
        """The module of the E5 adapter, whose file name is no module name."""
        spec = importlib.util.spec_from_file_location("e5_person_pty", ADAPTER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def native_raw(
        self,
        name: str,
        argv: list[str],
        env=(),
        stdin: str | None = None,
        cwd: str = "/w/cwd",
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess:
        """A native call in the CLI container with no terminal, judged by the caller from its raw result."""
        return self.call(
            name,
            [
                "docker",
                "exec",
                *(["-i"] if stdin is not None else []),
                "-w",
                cwd,
                *(a for k in env for a in ("-e", k)),
                self.cli,
                *argv,
            ],
            stdin,
            timeout=timeout,
        )

    def native_ok(self, name: str, argv: list[str], env=()) -> dict:
        """A native call that must succeed: exit 0, then its one JSON answer."""
        result = self.native_raw(name, argv, env)
        if result.returncode:
            raise Unexpected(
                f"{name}: exited {result.returncode}: {result.stderr.strip()[:400]}"
            )
        return self.answer_of(name, result)

    def answer_of(self, name: str, result: subprocess.CompletedProcess) -> dict:
        try:
            answer = json.loads(result.stdout)
        except ValueError as error:
            raise Unexpected(
                f"{name}: exit {result.returncode}, stdout is not one JSON answer: {error}"
            ) from error
        if not isinstance(answer, dict):
            raise Unexpected(f"{name}: the answer is not one JSON object")
        return answer

    def at_terminal(
        self, name: str, argv: list[str], prompts=(), succeed: bool = True
    ) -> dict:
        """One numbered call at a real terminal, through the reviewed adapter's terminal(): ARGV runs with a PTY as
        its controlling terminal, each expected prompt answered only once it appears, in order. Kept: argv, exit,
        the public transcript (discarded by the adapter if a secret ever echoed) and the prompts answered; never an
        answer's text. An OSError the adapter lets escape stops the journey with its completion unknown: the
        adapter has no creation-only boundary (its cleanup can raise after the child acted). Unless SUCCEED is false
        (an intended refusal, judged by the caller), a nonzero exit stops the journey."""
        self.step += 1
        stem = self.calls / f"{self.step:02d}-{name}"
        stem.with_suffix(".argv.json").write_text(
            json.dumps(argv) + "\n", encoding="utf-8"
        )
        try:
            result = self.e5.terminal(argv, prompts, timeout=CALL_TIMEOUT)
        except OSError as error:
            stem.with_suffix(".exit").write_text(
                f"terminal error, completion unknown: {error}\n", encoding="utf-8"
            )
            raise Unexpected(
                f"{name}: the terminal failed, its completion unknown: {error}; see {stem.name}"
            ) from error
        stem.with_suffix(".terminal.json").write_text(
            json.dumps(result, indent=2) + "\n", encoding="utf-8"
        )
        stem.with_suffix(".exit").write_text(f"{result['exit']}\n", encoding="utf-8")
        if result["error"] is not None:
            raise Unexpected(f"{name}: {result['error']}; see {stem.name}")
        if succeed and result["exit"] != 0:
            raise Unexpected(f"{name}: exited {result['exit']}; see {stem.name}")
        return result

    def terminal_answer(self, name: str, result: dict) -> dict:
        try:
            return self.e5.json_answer(result)
        except (RuntimeError, ValueError) as error:
            raise Unexpected(f"{name}: exit {result['exit']}, {error}") from error

    def person_exec(self, *argv: str, home: str | None = None) -> list[str]:
        return [
            "docker",
            "exec",
            "-it",
            "-w",
            "/exchange",
            "-e",
            f"DBUS_SESSION_BUS_ADDRESS={PERSON_BUS}",
            "-e",
            f"XDG_RUNTIME_DIR={PERSON_RUNTIME}",
            *(["-e", f"HOME={home}"] if home else []),
            self.person,
            *argv,
        ]

    def issuer_exec(self, *argv: str) -> list[str]:
        return [
            "docker",
            "exec",
            "-it",
            "-w",
            "/w/exchange",
            "-e",
            ISSUER_HOME,
            self.cli,
            CLI,
            "--identity-home",
            ISSUER_ROOT,
            *argv,
        ]

    def install_pair(self, role: str, container: str, installed: str) -> None:
        """ROLE's container gets the release pair through its installer into INSTALLED, in the user's own home;
        the aweb on PATH is that one, its bytes are the receipt's and its version names the receipt's."""
        result = self.call(
            f"{role}-install",
            [
                "docker",
                "exec",
                container,
                "/pair/aweb-release-pair",
                "install",
                "/pair/archive.tar.gz",
                installed,
                self.bundle_sha256,
            ],
        )
        if result.returncode:
            raise Unexpected(
                f"the release pair did not install for the {role}: {result.stderr.strip()}"
            )
        located = self.call(
            f"{role}-installed",
            ["docker", "exec", container, "sh", "-c", f"command -v {CLI}"],
        )
        path = located.stdout.strip()
        if located.returncode or path != f"{installed}/{CLI}":
            raise Unexpected(
                f"the {role}'s aweb on PATH is {path!r}, not the installed {installed}/{CLI}"
            )
        # The images have no sha256sum: the installed bytes are read out and digested here.
        read = self.call(
            f"{role}-installed-sha256",
            ["docker", "exec", container, "cat", path],
            binary=True,
        )
        digest = hashlib.sha256(read.stdout).hexdigest()
        if read.returncode or digest != self.executable_sha256:
            raise Unexpected(
                f"the {role}'s installed aweb read exited {read.returncode} with digest {digest}, not "
                f"the receipt's {self.executable_sha256}: {read.stderr.decode('utf-8', 'replace')}"
            )
        result = self.call(
            f"{role}-installed-version",
            ["docker", "exec", container, path, "version", "--json"],
        )
        check_version(result.stdout, result.returncode, self.version, self.revision)

    def machine_exec(self, *argv: str) -> list[str]:
        return ["docker", "exec", "-it", "-w", "/exchange", self.machine, *argv]

    def start_machine(self) -> None:
        """The machine role: the machine image as its own user, on the world's network with the run CA, sharing
        only the exchange directory with the person and the issuer; the pair installed with its installer into the
        user's own home and verified by its bytes; no identity yet."""
        network = self.network()
        user = network.index("--user")
        del network[user : user + 2]
        argv = [
            "docker",
            "run",
            "-d",
            "--pull",
            "never",
            "--name",
            self.machine,
            "--label",
            f"aweb.installed.project={self.state['project']}",
            *network,
            "-e",
            f"PATH={MACHINE_INSTALLED}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "-v",
            f"{self.archive}:/pair/archive.tar.gz:ro",
            "-v",
            f"{self.installer}:/pair/aweb-release-pair:ro",
            "-v",
            f"{self.exchange}:/exchange",
            "--workdir",
            "/exchange",
            "--entrypoint",
            "sleep",
            self.machine_image,
            "infinity",
        ]
        if self.call("machine-start", argv).returncode:
            raise Unexpected("the machine role did not start")
        self.install_pair("machine", self.machine, MACHINE_INSTALLED)
        fresh = self.call(
            "machine-fresh",
            [
                "docker",
                "exec",
                self.machine,
                "sh",
                "-eu",
                "-c",
                f'test "$(id -u)" != 0; test "$HOME" = {MACHINE_USER_HOME}; test ! -e {MACHINE_HOME}',
            ],
        )
        if fresh.returncode:
            raise Unexpected(f"machine-fresh exited {fresh.returncode}")

    def start_person(self) -> None:
        """The person role: the E5 person image as its own user, on the world's network with the run CA, sharing
        only the exchange directory with the issuer; the pair installed with its installer into the user's own home
        and verified by its bytes; a session bus and an unlocked Secret Service keyring, as the E5 adapter sets
        them up."""
        network = [a for a in self.network()]
        user = network.index("--user")
        del network[user : user + 2]
        argv = [
            "docker",
            "run",
            "-d",
            "--pull",
            "never",
            "--name",
            self.person,
            "--label",
            f"aweb.installed.project={self.state['project']}",
            *network,
            "-e",
            f"PATH={PERSON_INSTALLED}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "-v",
            f"{self.archive}:/pair/archive.tar.gz:ro",
            "-v",
            f"{self.installer}:/pair/aweb-release-pair:ro",
            "-v",
            f"{self.exchange}:/exchange",
            "--workdir",
            "/exchange",
            "--entrypoint",
            "sleep",
            self.person_image,
            "infinity",
        ]
        if self.call("person-start", argv).returncode:
            raise Unexpected("the person role did not start")
        self.install_pair("person", self.person, PERSON_INSTALLED)
        setup = [
            (
                "person-fresh",
                [
                    "sh",
                    "-eu",
                    "-c",
                    'test "$(id -u)" != 0; test ! -e "$HOME/.awid"; '
                    f"test ! -e {PERSON_BUS.split('=', 1)[1]}; mkdir -m 700 {PERSON_RUNTIME}; "
                    f"test ! -e {SECOND_PERSON_HOME}; mkdir -m 700 {SECOND_PERSON_HOME}",
                ],
                None,
            ),
            (
                "person-bus",
                [
                    "dbus-daemon",
                    "--session",
                    "--fork",
                    "--nopidfile",
                    f"--address={PERSON_BUS}",
                ],
                None,
            ),
            # The collection password ends at EOF, no newline; it is neither a person's passphrase nor kept.
            (
                "person-keyring-unlock",
                [
                    "env",
                    f"DBUS_SESSION_BUS_ADDRESS={PERSON_BUS}",
                    f"XDG_RUNTIME_DIR={PERSON_RUNTIME}",
                    "gnome-keyring-daemon",
                    "--unlock",
                    "--components=secrets",
                ],
                secrets.token_bytes(32).hex(),
            ),
            (
                "person-keyring-start",
                [
                    "env",
                    f"DBUS_SESSION_BUS_ADDRESS={PERSON_BUS}",
                    f"XDG_RUNTIME_DIR={PERSON_RUNTIME}",
                    "gnome-keyring-daemon",
                    "--start",
                    "--components=secrets",
                ],
                None,
            ),
        ]
        for name, command, data_in in setup:
            result = self.call(
                name,
                ["docker", "exec", *(["-i"] if data_in else []), self.person, *command],
                data_in,
            )
            if result.returncode:
                raise Unexpected(f"{name} exited {result.returncode}")

    def issue_namespace(self) -> None:
        """The person's issuer: namespace X prepared, its TXT published, registered, by its own root."""
        prepared = self.native_ok(
            "issuer-prepare",
            [
                CLI,
                "--identity-home",
                ISSUER_ROOT,
                "id",
                "namespace",
                "prepare-controller",
                "--domain",
                PERSON_DOMAIN,
                "--registry",
                self.origin,
                "--json",
            ],
            (ISSUER_HOME,),
        )
        if (
            prepared.get("status") != "prepared"
            or prepared.get("domain") != PERSON_DOMAIN
            or prepared.get("dns_name") != f"_awid.{PERSON_DOMAIN}"
            or not prepared.get("dns_value")
        ):
            raise Unexpected(f"the issuer's prepare answered {prepared}")
        self.world(
            "issuer-publish",
            "publish",
            str(self.work),
            prepared["dns_name"],
            prepared["dns_value"],
        )
        registered = self.native_ok(
            "issuer-register",
            [
                CLI,
                "--identity-home",
                ISSUER_ROOT,
                "id",
                "namespace",
                "register",
                "--domain",
                PERSON_DOMAIN,
                "--json",
            ],
            (ISSUER_HOME,),
        )
        if (
            registered.get("status") != "registered"
            or registered.get("domain") != PERSON_DOMAIN
        ):
            raise Unexpected(f"the issuer's registration answered {registered}")

    def enrol(self, recipient: str, home: str | None = None) -> tuple[str, str]:
        """One keychain person of X enrolled through the native flow: the root's invitation, init at the person's
        terminal (choose, repeat), the request (unlock), the root's receive, its approval at the root's terminal
        once the fingerprint it shows equals the one the person was given, and the import (unlock)."""
        passphrase = secrets.token_urlsafe(32)
        unlock = [("unlock", re.escape("Passphrase for that human key: "), passphrase)]
        invitation = self.native_ok(
            f"{recipient}-invitation",
            [
                CLI,
                "--identity-home",
                ISSUER_ROOT,
                "id",
                "child",
                "--as-root",
                "--domain",
                PERSON_DOMAIN,
                "invite",
                "--kind",
                "human",
                "--recipient",
                recipient,
                "--json",
            ],
            (ISSUER_HOME,),
        )
        if (
            invitation.get("kind") != "human"
            or invitation.get("domain") != PERSON_DOMAIN
            or invitation.get("parent") != {"kind": "namespace", "id": PERSON_DOMAIN}
            or not invitation.get("invitation_id")
        ):
            raise Unexpected(
                f"the root's invitation for {recipient} answered {invitation}"
            )
        init = self.at_terminal(
            f"{recipient}-init",
            self.person_exec(
                CLI,
                "id",
                "human",
                "init",
                "--domain",
                PERSON_DOMAIN,
                "--json",
                home=home,
            ),
            [
                (
                    "choose",
                    r"Choose a passphrase for your human key did:aw:[A-Za-z0-9]+ \(at least \d+ characters\): ",
                    passphrase,
                ),
                ("repeat", re.escape("Type the passphrase again: "), passphrase),
            ],
        )
        person, key = check_human_prepared(
            self.terminal_answer(f"{recipient}-init", init), init["exit"], PERSON_DOMAIN
        )
        selector = ["--human", person, "--human-domain", PERSON_DOMAIN]
        request_file = f"{recipient}-request.json"
        requested = self.at_terminal(
            f"{recipient}-request",
            self.person_exec(
                CLI,
                "id",
                "parent",
                "request",
                *selector,
                "--invitation-id",
                invitation["invitation_id"],
                "--root-parent",
                "--out",
                request_file,
                "--json",
                home=home,
            ),
            unlock,
        )
        request = check_parent_request(
            self.terminal_answer(f"{recipient}-request", requested),
            requested["exit"],
            person,
            invitation["invitation_id"],
        )
        received = self.native_raw(
            f"{recipient}-receive",
            [
                CLI,
                "--identity-home",
                ISSUER_ROOT,
                "id",
                "child",
                "--as-root",
                "--domain",
                PERSON_DOMAIN,
                "receive",
                f"/w/exchange/{request_file}",
                "--json",
            ],
            (ISSUER_HOME,),
        )
        check_received(
            self.answer_of(f"{recipient}-receive", received),
            received.returncode,
            request,
        )
        response_file = f"{recipient}-response.json"
        fingerprint = re.escape(
            f"Fingerprint {request[1]}. Does it match what {recipient} told you? [y/N] "
        )
        self.at_terminal(
            f"{recipient}-approve",
            self.issuer_exec(
                "id",
                "child",
                "--as-root",
                "--domain",
                PERSON_DOMAIN,
                "approve",
                request[0],
                "--out",
                response_file,
            ),
            [("fingerprint", fingerprint, "y")],
        )
        imported = self.at_terminal(
            f"{recipient}-import",
            self.person_exec(
                CLI,
                "id",
                "parent",
                "import",
                response_file,
                *selector,
                "--json",
                home=home,
            ),
            unlock,
        )
        check_imported(
            self.terminal_answer(f"{recipient}-import", imported),
            imported["exit"],
            request[0],
            person,
        )
        self.passphrases[person] = passphrase
        self.homes[person] = home
        return person, key

    def person_join(
        self,
        name: str,
        person: str,
        invitation: str,
        refusal: str | None = None,
        domain: str = PERSON_DOMAIN,
    ) -> tuple[str, dict]:
        """PERSON's `team join` at a real terminal as the person of DOMAIN, the domain that issued their ID, the
        invitation on stdin from a file, the answer on stdout to another (the terminal carries the prompt and the
        signature descriptions); the answer and the terminal."""
        (self.exchange / f"{name}.invitation").write_text(
            invitation if invitation.endswith("\n") else invitation + "\n",
            encoding="utf-8",
        )
        script = (
            'exec "$0" team join --human "$1" --human-domain "$2" --json < "$3" > "$4"'
        )
        passphrase = self.passphrases[person]
        # A refused join is refused before any custody or signature, so it is never prompted; a prompt the
        # client did show would go unanswered and fail the call.
        prompts = (
            [("unlock", re.escape("Passphrase for that human key: "), passphrase)]
            if passphrase and refusal is None
            else []
        )
        result = self.at_terminal(
            name,
            self.person_exec(
                "sh",
                "-c",
                script,
                CLI,
                person,
                domain,
                f"{name}.invitation",
                f"{name}.out",
                home=self.homes[person],
            ),
            prompts,
            succeed=refusal is None,
        )
        return (self.exchange / f"{name}.out").read_text(encoding="utf-8"), result

    def set_mode(self, name: str, path: str, mode: int) -> None:
        """A planned fixture step, numbered and kept like a call: PATH (a directory of this run's own mount, as the
        containers see it under /w) set to MODE. Not a repair: it runs only where the case places it."""
        self.step += 1
        stem = self.calls / f"{self.step:02d}-{name}"
        stem.with_suffix(".argv.json").write_text(
            json.dumps(["chmod", f"{mode:04o}", path]) + "\n", encoding="utf-8"
        )
        target = (self.fs / path.removeprefix("/w/")).resolve()
        if (
            not path.startswith("/w/")
            or not target.is_relative_to(self.fs.resolve())
            or not target.is_dir()
            or target == self.fs.resolve()
        ):
            stem.with_suffix(".exit").write_text(
                "refused: not a directory of the run's mount\n", encoding="utf-8"
            )
            raise Unexpected(
                f"{name}: {path} is not a directory of the run's own mount"
            )
        target.chmod(mode)
        stem.with_suffix(".exit").write_text("0\n", encoding="utf-8")

    def founder_join(self, name: str, created: dict) -> None:
        """J1: the selected founder joins her own admin membership with no terminal, the invitation on stdin."""
        result = self.native_raw(
            name,
            [
                CLI,
                "team",
                "join",
                "--human",
                created["founder_id"],
                "--human-domain",
                DOMAIN,
                "--json",
            ],
            stdin=founder_invitation(created),
        )
        check_founder_joined(
            self.answer_of(name, result), result.returncode, result.stderr, created
        )

    def j(self) -> None:
        # D1 founded, as w1 founds it.
        prepared = self.prepare("main")
        self.reader("prepare-read", prepared, "absent")
        self.publish(prepared)
        first = self.created("create", finish_argv(prepared, NAME), prepared)
        # J1: the canonical consumer, the selected founder with no terminal.
        self.founder_join("founder-join", first)
        self.roster(first)
        # Its neighbour: the selected founder's custody made non-private refuses the same join with its own cause,
        # never through the keychain; restored as a planned step, after which the valid join stands again.
        self.set_mode("unprotect-founder-home", "/w/homes/main", 0o755)
        refused = self.native_raw(
            "founder-join-unprotected",
            [
                CLI,
                "team",
                "join",
                "--human",
                first["founder_id"],
                "--human-domain",
                DOMAIN,
                "--json",
            ],
            stdin=founder_invitation(first),
        )
        check_selected_custody_refused(
            refused.stdout, refused.returncode, refused.stderr, first["founder_id"]
        )
        self.set_mode("protect-founder-home", "/w/homes/main", 0o700)
        self.founder_join("founder-join-protected-again", first)
        self.roster(first)
        # J2: a second founding from the same user HOME, its own working directory and founding home.
        second = self.prepare(
            "second", name="prepare-second", domain=SECOND_DOMAIN, cwd="/w/cwd-second"
        )
        self.reader("prepare-second-read", second, "absent", SECOND_DOMAIN)
        self.publish(second)
        created = self.aw_call(
            "create-second",
            finish_argv(second, "second", SECOND_DOMAIN),
            Expect(0, "created", "organisation_ready"),
            second["registry_url"],
            domain=SECOND_DOMAIN,
            cwd="/w/cwd-second",
        )
        check_originals(second, created, ORIGINAL)
        check_retained_other(created, first)
        self.reader("create-second-read", created, "current", SECOND_DOMAIN)
        # The default is unchanged: the first founder still opens with no terminal, after the second completed.
        self.founder_join("founder-join-after-second", first)
        self.roster(first)
        # J3: the founding home invites an outside keychain person, who joins at his own terminal.
        self.issue_namespace()
        self.start_person()
        bob, bob_key = self.enrol("bob")
        invited = self.native_raw(
            "invite-bob",
            [
                CLI,
                "team",
                "invite",
                bob,
                "--human-domain",
                PERSON_DOMAIN,
                "--name",
                "bob",
                "--team",
                f"admin:{DOMAIN}",
                "--founder-home",
                "/w/homes/main",
                "--json",
            ],
        )
        invite = self.answer_of("invite-bob", invited)
        certificate = check_invited(
            invite, invited.returncode, bob, bob_key, PERSON_DOMAIN
        )
        answer, terminal = self.person_join("bob-join", bob, invite["invitation"])
        check_person_joined(
            self.answer_of(
                "bob-join", subprocess.CompletedProcess([], terminal["exit"], answer)
            ),
            terminal["exit"],
            terminal["stdout"],
            "joined",
            bob,
            bob_key,
            PERSON_DOMAIN,
            certificate,
        )
        bob_row = person_row(first, certificate, bob, bob_key)
        self.roster(first, [bob_row])
        answer, terminal = self.person_join("bob-join-again", bob, invite["invitation"])
        check_person_joined(
            self.answer_of(
                "bob-join-again",
                subprocess.CompletedProcess([], terminal["exit"], answer),
            ),
            terminal["exit"],
            terminal["stdout"],
            "already_joined",
            bob,
            bob_key,
            PERSON_DOMAIN,
            certificate,
        )
        self.roster(first, [bob_row])
        # Another keychain person of X, in her own HOME, with Bob's invitation: refused before any signature, so
        # never prompted.
        carol, _ = self.enrol("carol", SECOND_PERSON_HOME)
        self.passphrases[carol] = None
        answer, terminal = self.person_join(
            "carol-join-bob-invitation",
            carol,
            invite["invitation"],
            refusal="member_mismatch",
        )
        check_coded_refusal(
            answer, terminal["exit"], terminal["stdout"], "member_mismatch"
        )
        self.roster(first, [bob_row])
        # An email address is no person's ID: refused, nothing signed or registered.
        emailed = self.native_raw(
            "invite-email",
            [
                CLI,
                "team",
                "invite",
                "bob@example.com",
                "--team",
                f"admin:{DOMAIN}",
                "--founder-home",
                "/w/homes/main",
                "--json",
            ],
        )
        check_coded_refusal(
            emailed.stdout,
            emailed.returncode,
            emailed.stderr,
            "email_invitation_unavailable",
        )
        self.roster(first, [bob_row])

    def a(self) -> None:
        # D1 founded, J1, and J3's Bob joined, as j does them.
        prepared = self.prepare("main")
        self.publish(prepared)
        first = self.created("create", finish_argv(prepared, NAME), prepared)
        self.roster(first)
        self.founder_join("founder-join", first)
        self.roster(first)
        self.issue_namespace()
        self.start_person()
        bob, bob_key = self.enrol("bob")
        invited = self.native_raw(
            "invite-bob",
            [
                CLI,
                "team",
                "invite",
                bob,
                "--human-domain",
                PERSON_DOMAIN,
                "--name",
                "bob",
                "--team",
                f"admin:{DOMAIN}",
                "--founder-home",
                "/w/homes/main",
                "--json",
            ],
        )
        invite = self.answer_of("invite-bob", invited)
        certificate = check_invited(
            invite, invited.returncode, bob, bob_key, PERSON_DOMAIN
        )
        answer, terminal = self.person_join("bob-join", bob, invite["invitation"])
        check_person_joined(
            self.answer_of(
                "bob-join", subprocess.CompletedProcess([], terminal["exit"], answer)
            ),
            terminal["exit"],
            terminal["stdout"],
            "joined",
            bob,
            bob_key,
            PERSON_DOMAIN,
            certificate,
        )
        bob_row = person_row(first, certificate, bob, bob_key)
        self.roster(first, [bob_row])
        # A1: D2 founded from its own founder home, as D1 was; its roster is its founder alone.
        second = self.prepare(
            "second-org", name="a1-prepare", domain=SECOND_DOMAIN, cwd="/w/cwd-second"
        )
        self.publish(second)
        created = self.aw_call(
            "a1-create",
            finish_argv(second, "second", SECOND_DOMAIN),
            Expect(0, "created", "organisation_ready"),
            second["registry_url"],
            domain=SECOND_DOMAIN,
            cwd="/w/cwd-second",
        )
        check_originals(second, created, ORIGINAL)
        self.roster(created, domain=SECOND_DOMAIN)
        # A2: D2's founder home invites the same Bob; the registry still names his J3 key.
        team = f"admin:{SECOND_DOMAIN}"
        invited = self.native_raw(
            "a2-invite-bob",
            [
                CLI,
                "team",
                "invite",
                bob,
                "--human-domain",
                PERSON_DOMAIN,
                "--name",
                "bob",
                "--team",
                team,
                "--founder-home",
                "/w/homes/second-org",
                "--json",
            ],
        )
        invite = self.answer_of("a2-invite-bob", invited)
        second_certificate = check_invited(
            invite, invited.returncode, bob, bob_key, PERSON_DOMAIN, team
        )
        if second_certificate == certificate:
            raise Unexpected(f"D2's invitation reuses J3's certificate {certificate}")
        # A3: Bob joins at his terminal with exactly one unlock; A4: the same join again is already_joined, the
        # same certificate (its unlock count is not specified, so not judged).
        for name, status in (
            ("a3-bob-join", "joined"),
            ("a4-bob-join-again", "already_joined"),
        ):
            answer, terminal = self.person_join(name, bob, invite["invitation"])
            if status == "joined":
                check_unlocks(terminal["stdout"], bob, 1)
            check_person_joined(
                self.answer_of(
                    name, subprocess.CompletedProcess([], terminal["exit"], answer)
                ),
                terminal["exit"],
                terminal["stdout"],
                status,
                bob,
                bob_key,
                PERSON_DOMAIN,
                second_certificate,
                team,
            )
        # A5: D2 lists its founder and Bob; D1's roster is exactly J3's.
        self.roster(
            created,
            [person_row(created, second_certificate, bob, bob_key, SECOND_DOMAIN)],
            domain=SECOND_DOMAIN,
        )
        self.roster(first, [bob_row])

    def person_command(
        self, name: str, person: str, argv: list[str]
    ) -> tuple[dict, dict]:
        """PERSON's command at a real terminal, its JSON answer to a file, the terminal carrying the unlock prompt
        and the signature descriptions; the answer and the terminal."""
        script = 'out="$1"; shift; exec "$@" > "$out"'
        passphrase = self.passphrases[person]
        prompts = [("unlock", re.escape("Passphrase for that human key: "), passphrase)]
        result = self.at_terminal(
            name,
            self.person_exec(
                "sh",
                "-c",
                script,
                "sh",
                f"{name}.out",
                CLI,
                *argv,
                home=self.homes[person],
            ),
            prompts,
        )
        answer = self.answer_of(
            name,
            subprocess.CompletedProcess(
                [],
                result["exit"],
                (self.exchange / f"{name}.out").read_text(encoding="utf-8"),
            ),
        )
        return answer, result

    def add_machine(self, person: str, domain: str) -> None:
        """PERSON of DOMAIN adds their machine: the machine's registered identity with no address, the person's
        invitation for it, the machine's request, the person's receive, the person's approval at their terminal
        (the fingerprint the machine was given, then one unlock), and the machine's import."""

        def machine_cli(*argv: str) -> list[str]:
            return self.machine_exec(CLI, "--identity-home", MACHINE_HOME, *argv)

        def person_cli(*argv: str) -> list[str]:
            return self.person_exec(
                CLI,
                "id",
                "child",
                "--human",
                person,
                "--human-domain",
                domain,
                *argv,
                home=self.homes[person],
            )

        created = self.at_terminal(
            "machine-create",
            machine_cli(
                "id", "create", "--no-address", "--registry", self.origin, "--json"
            ),
        )
        machine = check_machine_created(
            self.terminal_answer("machine-create", created),
            created["exit"],
            MACHINE_HOME,
            self.origin,
        )
        invited = self.at_terminal(
            "machine-invite",
            person_cli(
                "invite",
                "--kind",
                "agent",
                "--subject-id",
                machine,
                "--recipient",
                machine,
                "--json",
            ),
        )
        invitation = check_machine_invited(
            self.terminal_answer("machine-invite", invited),
            invited["exit"],
            person,
            domain,
        )
        request_file = "machine-request.json"
        requested = self.at_terminal(
            "machine-request",
            machine_cli(
                "id",
                "parent",
                "request",
                "--invitation-id",
                invitation,
                "--parent",
                person,
                "--domain",
                domain,
                "--out",
                request_file,
                "--json",
            ),
        )
        request = check_parent_request(
            self.terminal_answer("machine-request", requested),
            requested["exit"],
            machine,
            invitation,
            kind="agent",
        )
        received = self.at_terminal(
            "machine-receive", person_cli("receive", request_file, "--json")
        )
        check_received(
            self.terminal_answer("machine-receive", received),
            received["exit"],
            request,
        )
        response_file = "machine-response.json"
        self.at_terminal(
            "machine-approve",
            person_cli("approve", request[0], "--out", response_file),
            [
                (
                    "fingerprint",
                    re.escape(
                        f"Fingerprint {request[1]}. Does it match what {machine} told you? [y/N] "
                    ),
                    "y",
                ),
                (
                    "unlock",
                    re.escape("Passphrase for that human key: "),
                    self.passphrases[person],
                ),
            ],
        )
        imported = self.at_terminal(
            "machine-import",
            machine_cli(
                "id", "parent", "import", response_file, "--domain", domain, "--json"
            ),
        )
        check_imported(
            self.terminal_answer("machine-import", imported),
            imported["exit"],
            request[0],
            machine,
        )

    # The world's own server, for the cases beside this file.
    service = SERVICE

    def founded_and_joined(self) -> dict:
        """D1 founded, as w1 founds it, with no founder-read, and J1: its founder joined; the create's answer."""
        prepared = self.prepare("main")
        self.publish(prepared)
        first = self.aw_call(
            "create",
            finish_argv(prepared, NAME),
            Expect(0, "created", "organisation_ready"),
            prepared["registry_url"],
        )
        check_originals(prepared, first, ORIGINAL)
        self.roster(first)
        # J1: the selected founder joins her own admin membership with no terminal.
        self.founder_join("founder-join", first)
        return first

    def k(self) -> None:
        first = self.founded_and_joined()
        # J3: the founding home invites an outside keychain person, who joins at his own terminal.
        self.issue_namespace()
        self.start_person()
        bob, bob_key = self.enrol("bob")
        invited = self.native_raw(
            "invite-bob",
            [
                CLI,
                "team",
                "invite",
                bob,
                "--human-domain",
                PERSON_DOMAIN,
                "--name",
                "bob",
                "--team",
                f"admin:{DOMAIN}",
                "--founder-home",
                "/w/homes/main",
                "--json",
            ],
        )
        invite = self.answer_of("invite-bob", invited)
        certificate = check_invited(
            invite, invited.returncode, bob, bob_key, PERSON_DOMAIN
        )
        answer, terminal = self.person_join("bob-join", bob, invite["invitation"])
        check_person_joined(
            self.answer_of(
                "bob-join", subprocess.CompletedProcess([], terminal["exit"], answer)
            ),
            terminal["exit"],
            terminal["stdout"],
            "joined",
            bob,
            bob_key,
            PERSON_DOMAIN,
            certificate,
        )
        self.roster(first, [person_row(first, certificate, bob, bob_key)])
        # K5: Bob's message to the founder, one unlock, at least two signatures.
        answer, terminal = self.person_command(
            "k5-bob-send",
            bob,
            [
                "mail",
                "send",
                "--human",
                bob,
                "--human-domain",
                PERSON_DOMAIN,
                "--team",
                f"admin:{DOMAIN}",
                "--to",
                "founder",
                "--subject",
                "Hello",
                "--body",
                "From Bob",
                "--json",
            ],
        )
        message = check_sent(
            answer,
            terminal["exit"],
            terminal["stdout"],
            bob,
            first["founder_id"],
            first["founder_key"],
        )
        # K6: the founder's inbox holds it, verified.
        inbox = self.native_raw(
            "k6-founder-inbox",
            [
                CLI,
                "mail",
                "inbox",
                "--human",
                first["founder_id"],
                "--human-domain",
                DOMAIN,
                "--team",
                f"admin:{DOMAIN}",
                "--json",
            ],
        )
        check_inbox(
            self.answer_of("k6-founder-inbox", inbox),
            inbox.returncode,
            inbox.stderr,
            message,
            bob,
            bob_key,
            first["founder_id"],
        )
        # K7: Bob adds his machine, signing for it once.
        self.start_machine()
        self.add_machine(bob, PERSON_DOMAIN)

    def s(self) -> None:
        self.prepare_spawner()
        # Her account has this HOME before she founds: only then does the founding make the store of the wake service,
        # whose key holder keeps main's key.
        self.founder_account()
        first = self.founded_and_joined()
        founder, here = first["founder_id"], self.fs / "cwd"
        # S1: a HOME where nobody has signed in, the founder's own before her machine is added, and the admin team.
        (self.fs / "stranger").mkdir(mode=0o700)
        self.spawn_refused("s1-spawn-stranger", "E_TEAM_MEMBERSHIP", home="/w/stranger")
        self.spawn_refused("s1-spawn-no-machine", "E_MACHINE_NOT_ADDED")
        self.spawn_refused("s1-spawn-admin", "E_TEAM_ADMIN", team="admin")
        # S2: she adds this computer, signing with no unlock. No service manager runs here, so aweb adds it without
        # its background service, and says so (aweb internal/wakeservice CodeUnsupported).
        self.add_own_machine(founder, unmanaged="wake_service_unsupported")
        # S3: her first agent starts as org create says, and is a member of main that answers to her. Main's key
        # holder, in her wake service, lets it in, so that runs while an agent starts; no broker runs beside the
        # readings after it.
        with self.founder_wake("s3"):
            one = self.start_agent("s3", first, here, "claude")
        self.roster(first, agents=[one])
        homes = here / f"agents/{FIRST_SOUL}/instances"
        home = f"/w/cwd/agents/{FIRST_SOUL}/instances/{one['alias']}"
        seat_home = f"{home}/{seat_case.SEAT_HOME}"
        asked = self.native_raw(
            "s3-who", [CLI, "--identity-home", seat_home, "who", "--json"]
        )
        check_answers_to(self.answer_of("s3-who", asked), asked.returncode, founder)
        # And its mail comes through Claude's channel.
        seat_case.check_channel(
            json.loads((homes / one["alias"] / "instance.json").read_text())["launch"],
            self.wake_status("s3-wake-status", home),
            home,
        )
        # S4: of two teams that offer the soul, the start takes the one she is in, and refuses to choose between
        # two. A stranger is in neither.
        path = here / "aweb-org.yaml"
        path.write_text(offered_by_crew_too(path.read_text(encoding="utf-8")))
        self.spawn_refused("s4-spawn-stranger", "E_TEAM_MEMBERSHIP", home="/w/stranger")
        with self.founder_wake("s4"):
            two = self.start_agent("s4", first, here, "codex")
        self.roster(first, agents=[one, two])
        # On any other program, its home is registered for wakes.
        home = f"/w/cwd/agents/{FIRST_SOUL}/instances/{two['alias']}"
        seat_case.check_registered(
            json.loads(
                (
                    homes / two["alias"] / seat_case.ARTIFACTS / "10-result.json"
                ).read_text()
            ),
            self.wake_status("s4-wake-status", home),
            home,
            f"main:{DOMAIN}",
        )
        created = self.native_ok(
            "s4-create-crew",
            [
                *(CLI, "id", "team", "create", "--name", "crew"),
                *("--namespace", DOMAIN, "--founder-home", "/w/homes/main", "--json"),
            ],
        )
        if created.get("status") != "created":
            raise Unexpected(f"the crew team's create answered {created}")
        # Whoever creates a team is in it.
        self.spawn_refused("s4-spawn-either", "E_BAD_ARGS")
        # S5: in another organisation's main team, which she joins, the start asks its founder's key holder: none
        # answers here. The request has no final answer, so the home is kept (docs/machine-act.md, "What a failed
        # start left").
        second = self.prepare(
            "second-org", name="s5-prepare", domain=SECOND_DOMAIN, cwd="/w/cwd-second"
        )
        self.publish(second)
        created = self.aw_call(
            "s5-create",
            finish_argv(second, "second", SECOND_DOMAIN),
            Expect(0, "created", "organisation_ready"),
            second["registry_url"],
            domain=SECOND_DOMAIN,
            cwd="/w/cwd-second",
        )
        check_originals(second, created, ORIGINAL)
        check_retained_other(created, first)
        self.join_second(first)
        self.spawn_refused(
            "s5-spawn-second",
            "E_REQUIRED_HOOK_FAILED",
            cwd="cwd-second",
            kept="seat_admission_unsettled",
        )

    def wake_status(self, name: str, home: str) -> dict:
        return self.native_ok(name, [CLI, "wake", "status", "--home", home, "--json"])

    def start_agent(
        self, step: str, first: dict, directory: Path, harness: str
    ) -> dict:
        """The founder starts an agent on HARNESS in DIRECTORY, her organisation's, naming no team: one new home,
        whose start kept every step of admitting it to main; its row in main's roster."""
        before = self.agent_homes(directory)
        result = self.spawn(f"{step}-spawn", harness=harness)
        if result.returncode:
            raise Unexpected(
                f"the start exited {result.returncode}: {result.stdout.strip()[-800:]} {result.stderr.strip()[-800:]}"
            )
        self.answer_of(f"{step}-spawn", result)
        new = [home for home in self.agent_homes(directory) if home not in before]
        if len(new) != 1:
            raise Unexpected(f"the start left the new agent homes {new}, not one")
        files = {
            path.name: json.loads(path.read_text(encoding="utf-8"))
            for path in (new[0] / seat_case.ARTIFACTS).glob("*-result.json")
        }
        admitted = files.get("07-result.json", {})
        admission = admitted.get("admission") or {}
        seat_case.check_started(
            files,
            admission,
            admitted.get("binding_id"),
            f"main:{DOMAIN}",
            channel=harness == "claude",
        )
        # The kernel admits an agent under its instance's name, its home's.
        return seat_row(first, admission, new[0].name)

    def prepare_spawner(self) -> None:
        """What the founder's computer has before she starts an agent: a `claude` and a `codex` on PATH, which no
        start here runs. The world has no outside network, so git reads FRAMEWORK_URL, where a pair takes its framework package, from a local repository holding the pair's source revision."""
        source = self.fs / "aweb.git"
        source.mkdir()
        seat_case.git("init", "-q", "--bare", cwd=source)
        seat_case.git(
            "fetch",
            "-q",
            "--depth",
            "1",
            f"file://{REPO_ROOT}",
            f"{self.revision}:refs/heads/main",
            cwd=source,
        )
        prepared = self.call(
            "s-computer",
            [
                "docker",
                "exec",
                "--user",
                "0",
                self.cli,
                "sh",
                "-eu",
                "-c",
                f"git config --system url.file:///w/aweb.git.insteadOf {FRAMEWORK_URL}; "
                "ln -s /bin/false /usr/local/bin/claude; ln -s /bin/false /usr/local/bin/codex",
            ],
        )
        if prepared.returncode:
            raise Unexpected(
                f"the founder's computer was not prepared: {prepared.stderr.strip()}"
            )

    def spawn(
        self,
        name: str,
        home: str = "/w/user",
        cwd: str = "cwd",
        team: str | None = None,
        harness: str = "claude",
    ) -> subprocess.CompletedProcess:
        """`aweb spawn` of the first soul in CWD as whoever HOME is, into TEAM when it names one, launching nothing;
        its raw result."""
        return self.call(
            name,
            [
                "docker",
                "exec",
                "-w",
                f"/w/{cwd}",
                "-e",
                f"HOME={home}",
                self.cli,
                CLI,
                "--json",
                "spawn",
                FIRST_SOUL,
                *(["--team", team] if team else []),
                "--harness",
                harness,
                "--no-launch",
            ],
            timeout=seat_case.SPAWN_TIMEOUT,
        )

    def agent_homes(self, directory: Path) -> list[Path]:
        """The agents' homes under DIRECTORY, without the records the kernel keeps beside them."""
        return sorted(
            home
            for home in directory.glob("agents/*/instances/*")
            if home.name not in KERNEL_RECORDS
        )

    def spawn_refused(
        self,
        name: str,
        code: str,
        home: str = "/w/user",
        cwd: str = "cwd",
        team: str | None = None,
        kept: str | None = None,
    ) -> None:
        """A start refused with CODE, leaving no new home under CWD's agents/, or the one that it says it KEPT, and
        why."""
        before = self.agent_homes(self.fs / cwd)
        result = self.spawn(name, home, cwd, team)
        check_spawn_refused(result.stdout, result.returncode, result.stderr, code)
        after = self.agent_homes(self.fs / cwd)
        new = [each for each in after if each not in before]
        if (
            kept is None
            and after != before
            or kept
            and (len(new) != 1 or kept not in result.stdout)
        ):
            raise Unexpected(f"the refused start left the agent homes {after}")

    def add_own_machine(
        self,
        founder: str,
        name: str = "machine-add",
        home: str = "/w/user",
        cwd: str = "/w/cwd",
        unmanaged: str | None = None,
    ) -> None:
        """The person signed in as HOME (the founder unless named) adds the computer they are on, answering one
        question at their terminal. Both persons here are own-domain founders, whom the question calls "you"
        (aweb machine_add.go). The machine is added only once its background service runs (exit 0 and the added
        document); where it cannot run (UNMANAGED, the refusal's code: this HOME is not the user's own, or no
        service manager), the machine is added all the same and the command exits 1 with that code, so the add
        is confirmed by the machine's own ID being in HOME. Any other failure stops the journey."""
        question = (
            "Add this machine, so the agents on it act for you? aweb will also run in the background so mail "
            "reaches them, and Claude Code will trust their folders. [y/N] "
        )
        added = self.at_terminal(
            name,
            [
                "docker",
                "exec",
                "-it",
                "-w",
                cwd,
                *(("-e", f"HOME={home}") if home != "/w/user" else ()),
                self.cli,
                CLI,
                "machine",
                "add",
                "--json",
            ],
            [("add", re.escape(question), "y")],
            succeed=unmanaged is None,
        )
        if unmanaged is None:
            check_machine_added(self.terminal_answer(name, added), founder)
            return
        check_machine_added_unmanaged(
            added["exit"], self.terminal_answer(name, added), unmanaged
        )
        identity = f"{home}/.config/aw/machine/identity.yaml"
        held = self.call(
            f"{name}-identity", ["docker", "exec", self.cli, "test", "-s", identity]
        )
        if held.returncode != 0:
            raise Unexpected(
                f"{name}: machine add refused with {unmanaged}, and no machine ID is at {identity}"
            )

    def join_second(self, first: dict) -> None:
        """The second organisation invites the first's founder into its main team, who joins with no terminal."""
        team = f"main:{SECOND_DOMAIN}"
        invited = self.native_raw(
            "s5-invite",
            [
                CLI,
                "team",
                "invite",
                first["founder_id"],
                "--human-domain",
                DOMAIN,
                "--name",
                "guest",
                "--team",
                team,
                "--founder-home",
                "/w/homes/second-org",
                "--json",
            ],
        )
        invite = self.answer_of("s5-invite", invited)
        certificate = check_invited(
            invite,
            invited.returncode,
            first["founder_id"],
            first["founder_key"],
            DOMAIN,
            team,
            "guest",
        )
        joined = self.native_raw(
            "s5-join",
            [
                CLI,
                "team",
                "join",
                "--human",
                first["founder_id"],
                "--human-domain",
                DOMAIN,
                "--json",
            ],
            stdin=invite["invitation"] + "\n",
        )
        check_person_joined(
            self.answer_of("s5-join", joined),
            joined.returncode,
            joined.stderr,
            "joined",
            first["founder_id"],
            first["founder_key"],
            DOMAIN,
            certificate,
            team,
            "guest",
            selected=True,
        )

    def ox(self) -> None:
        """The manual case's founder half (scripts/e2e/manual/own_servers_colleague.md): OX1 the organisation at its
        own registry, served by its own server with member standing on, and the founder in main; OX2 her key
        holder. Then the colleague's home, empty, and manual.json naming the two terminals; the rest is typed."""
        self.prepare_spawner()
        self.founder_account()
        (self.fs / MANUAL_COLLEAGUE_HOME.removeprefix("/w/")).mkdir(mode=0o700)
        prepared = self.prepare("main", registry=SELF_HOSTED_ORIGIN, name="ox1-prepare")
        self.publish(prepared)
        first = self.aw_call(
            "ox1-create",
            [*finish_argv(prepared, NAME), "--service", SERVICE],
            Expect(0, "created", "organisation_ready", served=True),
            SELF_HOSTED_ORIGIN,
        )
        check_originals(prepared, first, ORIGINAL)
        self.roster(first)
        self.founder_join("ox1-founder-join", first)
        self.start_founder_wake()
        (self.work / "manual.json").write_text(
            json.dumps(
                {
                    "case": "ox",
                    "team": f"main:{DOMAIN}",
                    "team_name": "main",
                    "namespace": DOMAIN,
                    "founder_id": first["founder_id"],
                    # The founding's admin key, which removal signs with (remove()).
                    "founder_home": "/w/homes/main",
                    "founder_terminal": [
                        "docker",
                        "exec",
                        "-it",
                        "-w",
                        "/w/cwd",
                        self.cli,
                        "bash",
                    ],
                    "colleague_terminal": [
                        "docker",
                        "exec",
                        "-it",
                        "-w",
                        MANUAL_COLLEAGUE_HOME,
                        "-e",
                        f"HOME={MANUAL_COLLEAGUE_HOME}",
                        self.cli,
                        "bash",
                    ],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    def o(self) -> None:
        """Your own servers, with a colleague (aweb-adyx.43). O1 the organisation at its own registry, served by its
        own server; O2 the colleague's ID in their own namespace at the same registry; O3 invited by ID and joined; O4 mail both ways;
        O5 the founder's key holder; O6 the colleague's computer and agent, let into main; O7 the agent's mail both
        ways."""
        self.prepare_spawner()
        self.founder_account()
        main = f"main:{DOMAIN}"
        bob_env = (f"HOME={COLLEAGUE_HOME}",)
        for directory in (COLLEAGUE_HOME, COLLEAGUE_ORG):
            (self.fs / directory.removeprefix("/w/")).mkdir(mode=0o700)
        # O1: the founder's organisation at its own registry, its teams served by its own server, as
        # own-servers-install.md step 4 makes it.
        prepared = self.prepare("main", registry=SELF_HOSTED_ORIGIN, name="o1-prepare")
        self.publish(prepared)
        first = self.aw_call(
            "o1-create",
            [*finish_argv(prepared, NAME), "--service", SERVICE],
            Expect(0, "created", "organisation_ready", served=True),
            SELF_HOSTED_ORIGIN,
        )
        check_originals(prepared, first, ORIGINAL)
        self.roster(first)
        self.founder_join("o1-founder-join", first)
        # O2: the colleague's ID, in their own namespace at the same registry: their own founding there, so that they
        # are the person signed in on their computer, as one signed in at aweb.ai is.
        theirs = self.prepare(
            "bob",
            registry=SELF_HOSTED_ORIGIN,
            name="o2-prepare",
            domain=SECOND_DOMAIN,
            cwd=COLLEAGUE_ORG,
            env=bob_env,
        )
        self.publish(theirs)
        bob_org = self.aw_call(
            "o2-create",
            finish_argv(theirs, "bob", SECOND_DOMAIN),
            Expect(0, "created", "organisation_ready"),
            SELF_HOSTED_ORIGIN,
            env=bob_env,
            domain=SECOND_DOMAIN,
            cwd=COLLEAGUE_ORG,
        )
        check_originals(theirs, bob_org, ORIGINAL)
        bob, bob_key = bob_org["founder_id"], bob_org["founder_key"]
        # O3: invited into main by the ID they sent, at the founder's terminal in the organisation's directory, as
        # the guide says; they join at theirs, from their home, which leaves them the directory to start their
        # agents in. Neither names a person: each is the one signed in (signedInPerson, at a terminal).
        invited = self.at_terminal(
            "o3-invite",
            [
                *("docker", "exec", "-it", "-w", "/w/cwd", self.cli),
                *(CLI, "team", "invite", bob, "--human-domain", SECOND_DOMAIN),
                *("--name", "bob", "--json"),
            ],
        )
        invite = self.terminal_answer("o3-invite", invited)
        certificate = check_invited(
            invite, invited["exit"], bob, bob_key, SECOND_DOMAIN, main
        )
        joined = self.at_terminal(
            "o3-join",
            [
                *("docker", "exec", "-it", "-w", COLLEAGUE_HOME, "-e", bob_env[0]),
                *(self.cli, CLI, "team", "join", "--json"),
            ],
            [
                (
                    "invitation",
                    re.escape("Paste the team invitation you were sent: "),
                    invite["invitation"],
                )
            ],
        )
        check_person_joined(
            self.terminal_answer("o3-join", joined),
            joined["exit"],
            joined["stdout"],
            "joined",
            bob,
            bob_key,
            SECOND_DOMAIN,
            certificate,
            main,
            selected=True,
        )
        if not (
            self.fs / COLLEAGUE_START.removeprefix("/w/") / "aweb-org.yaml"
        ).is_file():
            raise Unexpected(
                f"the join left no {COLLEAGUE_START}/aweb-org.yaml to start agents in"
            )
        bob_row = main_person_row(first, certificate, bob, bob_key, SECOND_DOMAIN)
        self.roster(first, agents=[bob_row])
        # O4: mail both ways between the colleague and the founder.
        sent = self.first_send(
            "o4-bob-send",
            [
                *(CLI, "mail", "send", "--human", bob, "--human-domain", SECOND_DOMAIN),
                *(
                    "--team",
                    main,
                    "--to",
                    "founder",
                    "--subject",
                    "Hello",
                    "--body",
                    "From Bob",
                    "--json",
                ),
            ],
            env=bob_env,
            cwd=COLLEAGUE_HOME,
        )
        message = check_delivered(
            self.answer_of("o4-bob-send", sent),
            sent.returncode,
            first["founder_id"],
            first["founder_key"],
        )
        hello = message
        inbox = self.native_raw(
            "o4-founder-inbox",
            [
                *(CLI, "mail", "inbox", "--human", first["founder_id"]),
                *("--human-domain", DOMAIN, "--team", main, "--json"),
            ],
        )
        check_message(
            self.answer_of("o4-founder-inbox", inbox),
            inbox.returncode,
            message,
            {
                "from_alias": "bob",
                "from_stable_id": bob,
                "from_did": bob_key,
                "subject": "Hello",
                "body": "From Bob",
            },
        )
        sent = self.native_raw(
            "o4-founder-send",
            [
                *(
                    CLI,
                    "mail",
                    "send",
                    "--human",
                    first["founder_id"],
                    "--human-domain",
                    DOMAIN,
                ),
                *(
                    "--team",
                    main,
                    "--to",
                    "bob",
                    "--subject",
                    "Welcome",
                    "--body",
                    "From the founder",
                    "--json",
                ),
            ],
        )
        message = check_delivered(
            self.answer_of("o4-founder-send", sent), sent.returncode, bob, bob_key
        )
        inbox = self.native_raw(
            "o4-bob-inbox",
            [
                *(
                    CLI,
                    "mail",
                    "inbox",
                    "--human",
                    bob,
                    "--human-domain",
                    SECOND_DOMAIN,
                ),
                *("--team", main, "--json"),
            ],
            env=bob_env,
            cwd=COLLEAGUE_HOME,
        )
        founder_says = {
            "from_alias": "founder",
            "from_stable_id": first["founder_id"],
            "from_did": first["founder_key"],
        }
        check_message(
            self.answer_of("o4-bob-inbox", inbox),
            inbox.returncode,
            message,
            {**founder_says, "subject": "Welcome", "body": "From the founder"},
        )
        # O4: each of them syncs their mail to a program, the colleague through their own registry's standing.
        self.synced(
            "o4-bob-sync",
            ["--human", bob, "--human-domain", SECOND_DOMAIN, "--team", main],
            message,
            first["founder_id"],
            env=bob_env,
            cwd=COLLEAGUE_HOME,
        )
        self.synced(
            "o4-founder-sync",
            ["--human", first["founder_id"], "--human-domain", DOMAIN, "--team", main],
            hello,
            bob,
        )
        # O5: the founder's computer runs her wake service, whose key holder holds main's key.
        self.start_founder_wake()
        # O6: the colleague adds their computer and starts an agent there, from the directory the join left them;
        # the founder's key holder lets it into main.
        # Under the colleague's HOME, not this user's own, the background service cannot be set up
        # (aweb wake_service.go codeWakeServiceHome): the machine is added and the add exits 1 with that code.
        self.add_own_machine(
            bob,
            "o6-machine-add",
            COLLEAGUE_HOME,
            COLLEAGUE_START,
            unmanaged="wake_service_home",
        )
        start = self.fs / COLLEAGUE_START.removeprefix("/w/")
        before = self.agent_homes(start)
        result = self.spawn(
            "o6-spawn", home=COLLEAGUE_HOME, cwd=COLLEAGUE_START.removeprefix("/w/")
        )
        if result.returncode:
            raise Unexpected(
                f"the colleague's start exited {result.returncode}: {result.stdout.strip()[-800:]} "
                f"{result.stderr.strip()[-800:]}"
            )
        self.answer_of("o6-spawn", result)
        new = [home for home in self.agent_homes(start) if home not in before]
        if len(new) != 1:
            raise Unexpected(
                f"the colleague's start left the new agent homes {new}, not one"
            )
        files = {
            path.name: json.loads(path.read_text(encoding="utf-8"))
            for path in (new[0] / seat_case.ARTIFACTS).glob("*-result.json")
        }
        admitted = files.get("07-result.json", {})
        admission = admitted.get("admission") or {}
        seat_case.check_started(
            files, admission, admitted.get("binding_id"), main, channel=True
        )
        agent = seat_row(first, admission, new[0].name)
        self.roster(first, agents=[bob_row, agent])
        seat = f"{COLLEAGUE_START}/agents/{FIRST_SOUL}/instances/{new[0].name}/{seat_case.SEAT_HOME}"
        asked = self.native_raw(
            "o6-who", [CLI, "--identity-home", seat, "who", "--json"], env=bob_env
        )
        check_answers_to(self.answer_of("o6-who", asked), asked.returncode, bob)
        # O7: mail both ways between the colleague's agent and the founder.
        sent = self.native_raw(
            "o7-agent-send",
            [
                *(CLI, "--identity-home", seat, "mail", "send", "--to", "founder"),
                *("--subject", "Agent hello", "--body", "From Bob's agent", "--json"),
            ],
            env=bob_env,
        )
        message = check_delivered(
            self.answer_of("o7-agent-send", sent),
            sent.returncode,
            first["founder_id"],
            first["founder_key"],
        )
        inbox = self.native_raw(
            "o7-founder-inbox",
            [
                *(CLI, "mail", "inbox", "--human", first["founder_id"]),
                *("--human-domain", DOMAIN, "--team", main, "--json"),
            ],
        )
        check_message(
            self.answer_of("o7-founder-inbox", inbox),
            inbox.returncode,
            message,
            {
                "from_alias": new[0].name,
                "from_did": admission.get("member_did_key"),
                "subject": "Agent hello",
                "body": "From Bob's agent",
            },
        )
        sent = self.native_raw(
            "o7-founder-send",
            [
                *(
                    CLI,
                    "mail",
                    "send",
                    "--human",
                    first["founder_id"],
                    "--human-domain",
                    DOMAIN,
                ),
                *("--team", main, "--to", new[0].name, "--subject", "Agent welcome"),
                *("--body", "From the founder to the agent", "--json"),
            ],
        )
        message = check_delivered(
            self.answer_of("o7-founder-send", sent),
            sent.returncode,
            "",
            admission.get("member_did_key"),
        )
        inbox = self.native_raw(
            "o7-agent-inbox",
            [CLI, "--identity-home", seat, "mail", "inbox", "--json"],
            env=bob_env,
        )
        check_message(
            self.answer_of("o7-agent-inbox", inbox),
            inbox.returncode,
            message,
            {
                **founder_says,
                "subject": "Agent welcome",
                "body": "From the founder to the agent",
            },
        )
        # O8: the founder removes the colleague, who is then refused; then their agent, which is then refused.
        self.remove("o8-remove-bob", certificate)
        self.refused_send(
            "o8-bob-refused",
            [
                *(CLI, "mail", "send", "--human", bob),
                *("--human-domain", SECOND_DOMAIN, "--team", main),
            ],
            bob_env,
            COLLEAGUE_HOME,
        )
        self.remove("o8-remove-agent", admission.get("certificate_id") or "")
        self.refused_send(
            "o8-agent-refused",
            [CLI, "--identity-home", seat, "mail", "send"],
            bob_env,
            "/w/cwd",
        )
        self.roster(first)

    def founder_account(self) -> None:
        """The founder's computer as she has it: the account she runs aweb as, the CLI container's user, has the HOME
        she runs it in as its own home, so her founding's key holder can have its wake service (aweb wake_service.go
        ownHome). Checked as that same user."""
        uid, gid = self.user.split(":")
        changed = self.call(
            "o-founder-account",
            [
                *("docker", "exec", "--user", "0", self.cli, "sh", "-eu", "-c"),
                f'name=$(getent passwd {uid} | cut -d: -f1); if [ -z "$name" ]; then '
                f"echo 'founder:x:{uid}:{gid}::/w/user:/bin/sh' >> /etc/passwd; else "
                'sed -i "s#^\\($name:[^:]*:[^:]*:[^:]*:[^:]*:\\)[^:]*:#\\1/w/user:#" /etc/passwd; fi',
            ],
        )
        if changed.returncode:
            raise Unexpected(
                f"the founder's account was not set up: {changed.stderr.strip()}"
            )
        home = self.native_raw(
            "o-founder-account-home",
            ["sh", "-c", 'getent passwd "$(id -u)" | cut -d: -f6'],
        )
        if home.returncode or home.stdout.strip() != "/w/user":
            raise Unexpected(
                f"the founder's account home is {home.stdout.strip()!r}, not /w/user: {home.stderr.strip()}"
            )

    def synced(
        self,
        name: str,
        select: list[str],
        message_id: str,
        sender: str,
        env=(),
        cwd: str = "/w/cwd",
    ) -> None:
        """`aweb --json mail sync SELECT`, its stdin held open until it has shown MESSAGE_ID and a synced line after
        it, or SYNC_WAIT passes; then its stdin closes, which ends it, and it is stopped if it has not ended within
        5 s, and killed if it has not ended 2 s after that. Judged by check_synced."""
        sync = shlex.join([CLI, "--json", "mail", "sync", *select])
        mark = shlex.quote(f'"message_id":"{message_id}"')
        script = (
            'f=$(mktemp -u); out=$(mktemp); mkfifo "$f"; '
            f'sleep {SYNC_WAIT} > "$f" & holder=$!; '
            f'{sync} < "$f" > "$out" 2>/dev/null & pid=$!; '
            f"end=$(( $(date +%s) + {SYNC_WAIT} )); "
            'while kill -0 "$pid" 2>/dev/null && [ "$(date +%s)" -lt "$end" ]; do '
            f'awk -v m={mark} \'index($0, m) {{ seen = 1; next }} seen && index($0, "\\"type\\":\\"synced\\"") {{ found = 1 }} '
            'END { exit !found }\' "$out" && break; sleep 1; done; '
            'kill "$holder" 2>/dev/null; i=0; '
            'while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 5 ]; do sleep 1; i=$((i + 1)); done; '
            'kill "$pid" 2>/dev/null; i=0; '
            'while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 2 ]; do sleep 1; i=$((i + 1)); done; '
            'kill -KILL "$pid" 2>/dev/null; wait "$pid"; code=$?; cat "$out"; rm -f "$f" "$out"; exit "$code"'
        )
        result = self.native_raw(
            name, ["sh", "-c", script], env=env, cwd=cwd, timeout=SYNC_WAIT + 30
        )
        check_synced(result.stdout, result.returncode, select[-1], message_id, sender)

    def remove(self, name: str, certificate_id: str) -> None:
        """The founder removes CERTIFICATE_ID from main with her founding's admin key."""
        removed, status = self.native(
            name,
            [
                *(CLI, "id", "team", "remove-member", "--team", "main"),
                *("--namespace", DOMAIN, "--cert-id", certificate_id),
                *("--founder-home", "/w/homes/main", "--json"),
            ],
        )
        check_revoked(removed, status, certificate_id, f"main:{DOMAIN}")

    def first_send(self, name: str, argv: list[str], env, cwd: str):
        """The first mail to a service that has just begun to follow its registry: given again while the answer is
        standing_not_read_yet, within STANDING_WAIT, each try its own numbered call. The last result; how many
        tries it took is kept beside the calls."""
        end = time.monotonic() + STANDING_WAIT
        tries = 1
        result = self.native_raw(name, argv, env=env, cwd=cwd)
        while (
            standing_not_read_yet(result.stdout, result.returncode)
            and time.monotonic() + STANDING_EVERY < end
        ):
            time.sleep(STANDING_EVERY)
            tries += 1
            result = self.native_raw(f"{name}-{tries}", argv, env=env, cwd=cwd)
        self.step += 1
        (self.calls / f"{self.step:02d}-{name}-tries.json").write_text(
            json.dumps({"tries": tries}) + "\n", encoding="utf-8"
        )
        return result

    def refused_send(self, name: str, argv: list[str], env, cwd: str) -> None:
        """ARGV, a mail send to the founder, refused within REMOVAL_WAIT: tried every REMOVAL_EVERY seconds, each try
        its own numbered call given only the time left."""
        end = time.monotonic() + REMOVAL_WAIT
        attempt, last = 0, "no try"
        while (left := end - time.monotonic()) > 0:
            attempt += 1
            result = self.native_raw(
                f"{name}-{attempt}",
                [
                    *argv,
                    *("--to", "founder", "--subject", "After removal"),
                    *("--body", "Refused", "--json"),
                ],
                env=env,
                cwd=cwd,
                timeout=left,
            )
            try:
                check_refused_send(result.stdout, result.returncode, result.stderr)
                return
            except Unexpected as refused:
                last = str(refused)
            time.sleep(max(0.0, min(REMOVAL_EVERY, end - time.monotonic())))
        raise Unexpected(f"{name}: not refused within {REMOVAL_WAIT}s: {last}")

    @contextmanager
    def founder_wake(self, step: str):
        """The founder's wake service, running for the length of the block."""
        self.start_founder_wake(f"{step}-founder-wake", DEFAULT_ORIGIN)
        yield
        stopped = self.call(
            f"{step}-founder-wake-stop",
            [
                *("docker", "exec", self.cli, "sh", "-c"),
                f'pid=$(cat {FOUNDER_WAKE_PID}); kill "$pid"; i=0; while kill -0 "$pid" 2>/dev/null; do '
                '[ "$i" -lt 30 ] || exit 1; i=$((i + 1)); sleep 1; done',
            ],
        )
        if stopped.returncode:
            raise Unexpected(
                f"the founder's wake service did not end: {stopped.stderr.strip()}"
            )

    def start_founder_wake(
        self, name: str = "o5-founder-wake", registry: str = SELF_HOSTED_ORIGIN
    ) -> None:
        """The founder's wake service, supervised as aweb says to where no service manager runs (team_key_holder.go
        startKeyHolder): `aweb wake run --framework-node NODE` in her HOME, over the store her founding made, its
        output at FOUNDER_WAKE_LOG. Then, in one bounded call, its status once its key holder holds main's key, or
        the last status when KEY_HOLDER_WAIT passes; the log's screened tail is kept as a call either way."""
        started = self.call(
            name,
            [
                *("docker", "exec", "-d", "-w", "/w/cwd", self.cli, "sh", "-c"),
                f'echo $$ > {FOUNDER_WAKE_PID}; exec {CLI} wake run --framework-node "$(command -v node)" > {FOUNDER_WAKE_LOG} 2>&1',
            ],
        )
        if started.returncode:
            raise Unexpected(
                f"the founder's wake service did not start: {started.stderr.strip()}"
            )
        wait = (
            f"end=$(( $(date +%s) + {KEY_HOLDER_WAIT} )); "
            f"while :; do out=$({CLI} wake status --json 2>/dev/null) || out=; "
            f'case "$out" in *"main:{DOMAIN}"*) break;; esac; '
            '[ "$(date +%s)" -lt "$end" ] || break; sleep 1; done; printf "%s\\n" "$out"'
        )
        # The status and the log are read outside the numbered calls, which keep their whole output: the holder's
        # error is in both (team_key_holder.go), so only the status's allowed fields and the log's screened tail
        # are kept.
        try:
            asked = subprocess.run(
                ["docker", "exec", "-w", "/w/cwd", self.cli, "sh", "-c", wait],
                capture_output=True,
                text=True,
                timeout=KEY_HOLDER_WAIT + 30,
            )
            status = json.loads(asked.stdout) if asked.stdout.strip() else {}
        except (OSError, subprocess.TimeoutExpired, ValueError):
            status = {}
        fields = key_holder_fields(status)
        self.step += 1
        (self.calls / f"{self.step:02d}-key-holder.json").write_text(
            json.dumps(fields, indent=2) + "\n", encoding="utf-8"
        )
        try:
            read = subprocess.run(
                ["docker", "exec", self.cli, "cat", FOUNDER_WAKE_LOG],
                capture_output=True,
                text=True,
                timeout=30,
            )
            logged = (
                read.stdout
                if read.returncode == 0
                else f"(not read: exit {read.returncode})"
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            logged = f"(not read: {type(error).__name__})"
        self.step += 1
        (self.calls / f"{self.step:02d}-founder-wake-log.txt").write_text(
            screened(logged), encoding="utf-8"
        )
        try:
            check_key_holder(fields, f"main:{DOMAIN}", registry)
        except Unexpected as failed:
            raise Unexpected(
                f"{failed}; the wake service said: {screened(logged, 8)!r}"
            ) from failed

    def m(self) -> None:
        import mailbox_case

        image = os.environ.get("FOUNDER_OPERATOR_IMAGE", "")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
            raise Unexpected(f"FOUNDER_OPERATOR_IMAGE {image!r} is not one image id")
        if (
            self.state.get("services", {}).get("hosts", {}).get("holder")
            != f"holder.{CASES['m']['services']}"
        ):
            raise Unexpected("the world has no case m services")
        try:
            mailbox_case.Case(self, image).run()
        except mailbox_case.Refused as refused:
            raise Unexpected(str(refused)) from refused

    def person_files(self, name: str, home: str) -> list[str]:
        """Every file under the person's HOME with its size, modification and change times (the person image has
        no sha256sum): what a refused admission must leave unchanged, teams.yaml and the record included."""
        listed = self.call(
            name,
            [
                "docker",
                "exec",
                self.person,
                "find",
                home,
                "-xdev",
                "-type",
                "f",
                "-printf",
                "%P %s %T@ %C@\\n",
            ],
        )
        if listed.returncode:
            raise Unexpected(
                f"{name}: listing {home} exited {listed.returncode}: {listed.stderr.strip()}"
            )
        return sorted(listed.stdout.splitlines())

    def c(self) -> None:
        import mailbox_case

        image = os.environ.get("FOUNDER_OPERATOR_IMAGE", "")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
            raise Unexpected(f"FOUNDER_OPERATOR_IMAGE {image!r} is not one image id")
        domain = CASES["c"]["services"]
        # awebai.org founded and J1, as j and k do them.
        prepared = self.prepare("main")
        self.publish(prepared)
        first = self.created("create", finish_argv(prepared, NAME), prepared)
        self.roster(first)
        self.founder_join("founder-join", first)
        self.roster(first)
        # C1/C2: Bob's ID issued from the mailed code, as case m issues it; his key current; no admin:awebai.org row.
        issuer = mailbox_case.Case(self, image)
        try:
            issuer.operator_up()
            bob, answer, *_ = issuer.bob_registered()
            bob_key = answer["did_key"]
            self.roster(first)
            self.passphrases[bob], self.homes[bob] = (
                issuer.passphrases[bob],
                issuer.homes[bob],
            )
            before = self.person_files("c3-bob-files-before", self.homes[bob])
            # C3: an invitation that is not his is refused before any custody or signature.
            refused, terminal = self.person_join(
                "c3-bob-join-not-his",
                bob,
                founder_invitation(first),
                refusal="member_mismatch",
                domain=domain,
            )
            check_coded_refusal(
                refused, terminal["exit"], terminal["stdout"], "member_mismatch"
            )
            mailbox_case.check_current_key(issuer.key_read("c3-bob-key", bob), bob_key)
            self.roster(first)
            if self.person_files("c3-bob-files-after", self.homes[bob]) != before:
                raise Unexpected("the refused join changed the files under Bob's HOME")
            # C4: the founder home invites the same issued ID into admin:awebai.org.
            invited = self.native_raw(
                "c4-invite-bob",
                [
                    CLI,
                    "team",
                    "invite",
                    bob,
                    "--human-domain",
                    domain,
                    "--name",
                    "bob",
                    "--team",
                    f"admin:{DOMAIN}",
                    "--founder-home",
                    "/w/homes/main",
                    "--json",
                ],
            )
            invite = self.answer_of("c4-invite-bob", invited)
            certificate = check_invited(
                invite, invited.returncode, bob, bob_key, domain
            )
            # C5: Bob joins at his terminal with one unlock; the same join again is already_joined.
            for name, status in (
                ("c5-bob-join", "joined"),
                ("c5-bob-join-again", "already_joined"),
            ):
                joined, terminal = self.person_join(
                    name, bob, invite["invitation"], domain=domain
                )
                if status == "joined":
                    check_unlocks(terminal["stdout"], bob, 1)
                check_person_joined(
                    self.answer_of(
                        name, subprocess.CompletedProcess([], terminal["exit"], joined)
                    ),
                    terminal["exit"],
                    terminal["stdout"],
                    status,
                    bob,
                    bob_key,
                    domain,
                    certificate,
                )
            # C6: the founder and Bob; his key unchanged, no second ID.
            self.roster(first, [person_row(first, certificate, bob, bob_key)])
            mailbox_case.check_current_key(issuer.key_read("c6-bob-key", bob), bob_key)
        except mailbox_case.Refused as failed:
            raise Unexpected(str(failed)) from failed

    def run(self) -> None:
        if self.case in ("j", "m", "k", "a", "c", "s", "o", "ox"):
            self.e5 = self.adapter()
            self.person = f"{self.state['project']}-person"
            self.exchange = self.fs / "exchange"
            self.exchange.mkdir()
            # Shared by the person role and the machine role (each its own user) and the issuer (the host user).
            self.exchange.chmod(0o777)
            for directory in ("cwd-second", "issuer"):
                (self.fs / directory).mkdir(mode=0o700)
            self.passphrases, self.homes = {}, {}
        if self.case in ("k", "s", "o", "ox"):
            self.machine = f"{self.state['project']}-machine"
            self.machine_image = os.environ.get(MACHINE_IMAGE_ENV, "")
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", self.machine_image):
                raise Unexpected(
                    f"{MACHINE_IMAGE_ENV} {self.machine_image!r} is not one image id"
                )
        self.start()
        getattr(self, self.case if not CASES[self.case]["loss"] else "lost")()


def main(argv: list[str]) -> int:
    if len(argv) != 7 or argv[2] not in CASES:
        raise SystemExit(
            f"usage: founder_journey.py WORK CASE ARCHIVE INSTALLER RECEIPT READ "
            f"(CASE one of {', '.join(CASES)})"
        )
    work = Path(argv[1]).resolve()
    # Docker Desktop's CLI prints a "What's next" hint on a terminal after `docker exec -it`, into the transcript a
    # terminal call's answer is read from (run 7, step 36). Every Docker client the journey starts inherits this,
    # the adapter's terminal children included.
    os.environ["DOCKER_CLI_HINTS"] = "false"
    verdict = {"case": argv[2], "result": "passed", "step": None, "reason": None}
    journey = None
    try:
        journey = Journey(work, argv[2], *(Path(a).resolve() for a in argv[3:7]))
        journey.run()
    except Unexpected as unexpected:
        verdict.update(
            result="failed", step=journey.step if journey else 0, reason=str(unexpected)
        )
    except Exception as error:  # the verdict is still written; the world's teardown stays with its owner
        verdict.update(
            result="failed",
            step=journey.step if journey else 0,
            reason=f"{type(error).__name__}: {error}",
        )
    (work / "journey.json").write_text(
        json.dumps(verdict, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(verdict))
    return 0 if verdict["result"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))

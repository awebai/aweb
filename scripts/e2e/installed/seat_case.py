"""The judges of what a team agent's start leaves, and git for the repositories a case makes.

They read the shapes the client and the seat start write: aweb id_team_admit_guarded.go (guardedAdmitOutput),
id_team_fetch_guarded.go (guardedFetchOutput), wake_status.go, and aweb.messaging lib/receipt.mjs (STEPS, the
NN-result.json names)."""

import subprocess
from pathlib import Path

# aweb.messaging lib/receipt.mjs STEPS: the seat start's steps, in order; step N's files are NN-intent.json and
# NN-result.json under ARTIFACTS in the instance home.
STEPS = [
    "create",
    "invite",
    "request",
    "receive",
    "approve",
    "import",
    "admit",
    "certificate",
    "connect",
    "wake",
]
ARTIFACTS = ".aweb-seat-binding-v1"
SEAT_HOME = ".aweb-standing-seat"
# How a Claude agent gets its mail: the start's launch of aweb's own channel plugin (seat-start.mjs).
CHANNEL = "plugin:aweb-channel-standing@inline"
SETTLED = {"admitted", "recovered", "already_admitted"}
# The kernel's hook has 120 s; the spawn around it, its sync and its readback get more.
SPAWN_TIMEOUT = 300


class Refused(Exception):
    """A step 5 judge's refusal: what was read, and what was expected."""


def git(*argv: str, cwd: Path) -> str:
    """Git with no automatic maintenance: a commit would otherwise start a detached repack that rewrites the
    staged repository while it is opened or copied (maintenance.auto; gc.auto for gits before maintenance)."""
    return subprocess.run(
        [
            "git",
            "-c",
            "maintenance.auto=false",
            "-c",
            "gc.auto=0",
            "-c",
            "user.name=installed journeys",
            "-c",
            "user.email=journeys@invalid",
            *argv,
        ],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def check_registered(result: dict, status: dict, home: str, team_id: str) -> dict:
    """The wake step's result (10-result.json, the guarded `wake register` answer) and the installed client's
    `wake status --home HOME --json`: HOME is registered for the seat's own identity home in TEAM_ID. No broker
    runs beside the seat start, so the one verdict is daemon_not_running, and the row is the store's own
    (aweb wake_status.go, wake_registry.go statusFromStandingStore). The row."""
    seat_home = f"{home}/{SEAT_HOME}"
    if (
        result.get("status") not in {"registered", "already_registered"}
        or result.get("home") != home
        or result.get("identity_home") != seat_home
        or result.get("team_id") != team_id
    ):
        raise Refused(
            f"the wake step answered {result}, not {home} registered for {seat_home} in {team_id}"
        )
    readiness = status.get("readiness") or {}
    rows = [row for row in status.get("instances") or [] if row.get("home") == home]
    if (
        status.get("daemon_running") is not False
        or readiness.get("home") != home
        or readiness.get("code") != "daemon_not_running"
        or status.get("registration_faults")
        or len(rows) != 1
        or rows[0].get("identity_home") != seat_home
        or [
            (r.get("identity_home"), r.get("team_id"))
            for r in rows[0].get("receive_identities") or []
        ]
        != [(seat_home, team_id)]
    ):
        raise Refused(
            f"wake status for {home} is {status}; expected its one registration, for {seat_home} in {team_id}"
        )
    return rows[0]


def check_channel(launch: dict, status: dict, home: str) -> None:
    """A Claude agent's mail comes through its own channel: its recorded LAUNCH loads the plugin and says so to
    the agent, and the installed client's `wake status --home HOME --json` has no registration of HOME. No broker
    runs, so its one verdict is daemon_not_running, registered or not: the row is what tells."""
    hooks = launch.get("hooks") or {}
    if (
        CHANNEL not in (hooks.get("launch") or {}).get("claude", "").split()
        or (hooks.get("env") or {}).get("AWEB_DELIVERY") != "channel"
    ):
        raise Refused(f"the launch {hooks} loads no {CHANNEL}")
    readiness = status.get("readiness") or {}
    if (
        readiness.get("home") != home
        or readiness.get("code") != "daemon_not_running"
        or status.get("registration_faults")
        or any(row.get("home") == home for row in status.get("instances") or [])
    ):
        raise Refused(f"wake status for {home} is {status}; expected no registration")


def check_started(
    files: dict, admission: dict, binding_id: str, team_id: str, channel: bool = False
) -> None:
    """The seat start's kept results: one for every step, the wake left out where Claude's CHANNEL delivers; the
    admit's is the settled admission handed back; the certificate step installed exactly that certificate for this
    binding."""
    steps = [
        f"{i:02d}-result.json"
        for i, step in enumerate(STEPS, 1)
        if not (channel and step == "wake")
    ]
    if sorted(files) != steps:
        raise Refused(f"the seat start kept {sorted(files)}, not {steps}")
    created = (files["01-result.json"].get("seat") or {}).get("did_key")
    if created != admission.get("member_did_key"):
        raise Refused(
            f"the seat created is {created}, not the admitted {admission.get('member_did_key')}"
        )
    admitted = files["07-result.json"]
    if admitted.get("status") not in SETTLED or admitted.get("admission") != admission:
        raise Refused(f"the admit result is {admitted}, not the admission {admission}")
    fetched = files["08-result.json"]
    if (
        fetched.get("certificate_id") != admission["certificate_id"]
        or fetched.get("binding_id") != binding_id
        or fetched.get("team_id") != team_id
    ):
        raise Refused(
            f"the certificate result is {fetched}, not {admission['certificate_id']} for {binding_id}"
        )

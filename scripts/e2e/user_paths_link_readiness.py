#!/usr/bin/env python3
"""The link entry's readiness check, run in the lane's `cli` container once
the run CA is in its system store. It stops before the first human prompt:
nothing here runs native, answers a prompt or holds a key.

- origin: ORIGIN/ready answers 200 at the service checkout's commit through
  the system store, and registry-proof's origin_faults finds nothing (TLS
  with the system store only; the unsigned link refused exactly).
- worker and mail sink: one real sign-in start for ADDRESS answers 202, and
  the worker's one mail reaches the run-local sink. Only the message count
  and recipients are kept, never a subject or body.
- store readback: the service's own database holds that one attempt and one
  sent mail, nothing refused, and no account or session.
- link reads: registry-proof's link reads, each run once for a never-linked
  probe through the attended path's own reader (user_paths_link_steps.read),
  find the person unlinked and nothing for them (user_paths_link.ready_faults).
  This shows the reads execute on the migrated schema; the populated rows
  are the attended run's.

Usage: user_paths_link_readiness.py ORIGIN SERVICE_SHA ADDRESS OUTPUT
"""

import json
import os
from pathlib import Path
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
import user_paths_aweb as lane  # noqa: E402
import user_paths_link_steps as link_steps  # noqa: E402

# The reader the attended link step uses: the link service's own database.
LINK_READ = link_steps.read

SINK = "http://mail-sink:8025/"
# Counts only: nothing sealed, no address and no code.
STORE_READ = (
    "SELECT"
    " (SELECT count(*) FROM aweb_cloud.sign_in_attempts)::int AS sign_in_attempts,"
    " (SELECT count(*) FILTER (WHERE sent_at IS NOT NULL) FROM aweb_cloud.email_outbox)::int AS sent,"
    " (SELECT count(*) FILTER (WHERE refused_at IS NOT NULL) FROM aweb_cloud.email_outbox)::int AS refused,"
    " (SELECT count(*) FROM aweb_cloud.accounts)::int AS accounts,"
    " (SELECT count(*) FROM aweb_cloud.sessions)::int AS sessions"
)
STORE_EXPECTED = dict(sign_in_attempts=1, sent=1, refused=0, accounts=0, sessions=0)


def origin_check(status, ready, service_sha, faults):
    """The origin piece from /ready's status and answer and origin_faults."""
    git_sha = ready.get("git_sha") if isinstance(ready, dict) else None
    return dict(
        ok=status == 200 and git_sha == service_sha and not faults,
        kind="behaviour",
        detail=dict(ready=status, git_sha=git_sha, faults=list(faults)),
    )


def mail_check(start_status, listing, address):
    """The worker-and-sink piece: the start accepted, then exactly one mail,
    to address. Keeps the count and recipients only."""
    recipients = (
        [message.get("to") for message in listing if isinstance(message, dict)]
        if isinstance(listing, list)
        else None
    )
    return dict(
        ok=start_status == 202 and recipients == [address],
        kind="behaviour",
        detail=dict(
            start=start_status,
            messages=len(recipients) if recipients is not None else None,
            to=recipients,
        ),
    )


def store_check(row):
    """The store piece from STORE_READ's one row."""
    return dict(ok=row == STORE_EXPECTED, kind="behaviour", detail=row)


def request(url, *, data=None, headers=None, timeout=10):
    """-> (status, body bytes); an HTTP error status is an answer, not a raise."""
    prepared = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        with urllib.request.urlopen(
            prepared, timeout=timeout, context=ssl.create_default_context()
        ) as answered:
            return answered.status, answered.read()
    except urllib.error.HTTPError as refused:
        return refused.code, refused.read()


def ready(origin, deadline):
    """ORIGIN/ready once it answers 200, or its last answer at deadline."""
    while True:
        try:
            status, body = request(origin + "/ready")
        except OSError:
            status, body = None, b""
        if status == 200 or time.monotonic() > deadline:
            try:
                return status, json.loads(body or b"{}")
            except ValueError:
                return status, {}
        time.sleep(1)


def sink_listing(address, deadline):
    """The sink's messages once one to address arrives, or at deadline."""
    while True:
        try:
            status, body = request(SINK)
            listing = json.loads(body) if status == 200 else None
        except (OSError, ValueError):
            listing = None
        if isinstance(listing, list) and any(
            isinstance(m, dict) and m.get("to") == address for m in listing
        ):
            return listing
        if time.monotonic() > deadline:
            return listing
        time.sleep(1)


def store_row(deadline):
    """STORE_READ's row once the mail is marked sent, or at deadline."""
    while True:
        row = lane.server_row(STORE_READ, database="link")
        if (row and row.get("sent")) or time.monotonic() > deadline:
            return row
        time.sleep(1)


def link_reads_check(judge):
    """judge() -> the link reads' faults. A read that raises is a fault with
    its error, so the rest of readiness still runs."""
    try:
        faults = judge()
    except Exception as error:
        faults = [f"a read failed: {error}"]
    return dict(
        ok=not faults,
        kind="behaviour",
        detail=dict(
            faults=faults,
            scope="each link read once, for a never-linked probe, on the migrated"
            " link database; the attended run reads the populated rows",
        ),
    )


def link_reads():
    """Registry Proof's ready_faults through the attended path's reader."""
    return link_reads_check(lambda: link_steps.link.ready_faults(LINK_READ))


def main(argv):
    if len(argv) != 4:
        raise SystemExit(__doc__.split("Usage: ")[1])
    origin, service_sha, address, output = argv[0], argv[1], argv[2], Path(argv[3])
    import user_paths_link as link

    link.system_store_only(os.environ)
    status, answer = ready(origin, time.monotonic() + 120)
    checks = dict(
        origin=origin_check(
            status, answer, service_sha, link.origin_faults(origin, dict(os.environ))
        )
    )
    started, _ = request(
        origin + "/auth/email/start",
        data=urllib.parse.urlencode(dict(address=address)).encode(),
        headers={"Origin": origin, "Content-Type": "application/x-www-form-urlencoded"},
    )
    checks["worker and mail sink"] = mail_check(
        started, sink_listing(address, time.monotonic() + 120), address
    )
    checks["store readback"] = store_check(store_row(time.monotonic() + 30))
    checks["link reads"] = link_reads()
    output.write_text(json.dumps(checks, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

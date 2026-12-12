#!/usr/bin/env python3
"""Apply one permanent resident through the local own-domain setup workflow."""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

HAND_BACK_LIMIT = 16384
RECEIPT_LIMIT = 8192


def unique_members(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate export receipt member")
        result[name] = value
    return result


def reject_json_constant(_value):
    raise ValueError("invalid JSON constant in export receipt")


def verify_export(raw, team, certificate, owner=None):
    if len(raw) > RECEIPT_LIMIT:
        raise ValueError("export receipt is too large")
    result = json.loads(
        raw, object_pairs_hook=unique_members, parse_constant=reject_json_constant
    )
    if (
        not isinstance(result, dict)
        or result.get("status") != "exported"
        or result.get("team_id") != team
        or result.get("certificate_id") != certificate
    ):
        raise ValueError(
            "export receipt did not match the expected team and certificate"
        )
    if owner is not None:
        person = result.get("person")
        if (
            not isinstance(person, dict)
            or (person.get("did_aw"), person.get("domain")) != owner
        ):
            raise ValueError(
                "export receipt did not match the selected owner and issuer"
            )


def read_handback(path):
    with path.open("rb") as stream:
        data = stream.read(HAND_BACK_LIMIT + 1)
    if len(data) > HAND_BACK_LIMIT or not data.endswith(b"\n"):
        raise ValueError("invalid protected membership handback")
    return data


class Setup:
    def __init__(self):
        self.child = None
        self.signal = None

    def interrupt(self, signum, _frame):
        if self.signal is None:
            self.signal = signum
            self.stop_child()

    def stop_child(self):
        if self.child is not None:
            self.child.terminate()
            signal.setitimer(signal.ITIMER_REAL, 1)

    def kill_child(self, _signum, _frame):
        if self.child is not None:
            self.child.kill()

    def run(self, args, *, capture=False, evidence=None, env=None):
        if self.signal is not None:
            raise InterruptedError
        with subprocess.Popen(
            args,
            stdin=subprocess.PIPE if evidence is not None else None,
            stdout=subprocess.PIPE if capture else None,
            env=env,
        ) as process:
            self.child = process
            if self.signal is not None:
                self.stop_child()
            try:
                # Submit the whole stream once. Older Python retries after a
                # timeout can stop writing an input pipe before EOF.
                output, _ = process.communicate(input=evidence)
            finally:
                self.child = None
                signal.setitimer(signal.ITIMER_REAL, 0)
            if self.signal is not None:
                raise InterruptedError
            if process.returncode != 0:
                raise subprocess.CalledProcessError(process.returncode, args)
            return output


def main(args):
    if len(args) != 9 or any(not value.strip() for value in args):
        print(
            "Supply DOMAIN TEAM OWNER_DID OWNER_ISSUER OWNER_CERT RESIDENT_HOME "
            "RESIDENT_DID RESIDENT_CERT FOUNDER_HOME as nonblank arguments.",
            file=sys.stderr,
        )
        return 2

    (
        domain,
        team,
        owner,
        issuer,
        owner_cert,
        resident_home,
        resident,
        resident_cert,
        founder_home,
    ) = args
    expected_team = f"{team}:{domain}"
    setup = Setup()
    for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, setup.interrupt)
    signal.signal(signal.SIGALRM, setup.kill_child)
    person_env = {
        key: value
        for key, value in os.environ.items()
        if key not in ("AWEB_IDENTITY_HOME", "AWEB_STANDING_IDENTITY_HOME")
    }
    try:
        # Keep the native export writer's final and staging entries private.
        # TemporaryDirectory cleans only this fresh directory after the child exits.
        with tempfile.TemporaryDirectory(
            prefix="aweb-permanent-apply.", dir=Path(tempfile.gettempdir()).resolve()
        ) as directory:
            owner_file = Path(directory) / "owner.json"
            resident_file = Path(directory) / "resident.json"
            verify_export(
                setup.run(
                    [
                        "aweb",
                        "id",
                        "team",
                        "fetch-cert",
                        "--human",
                        owner,
                        "--human-domain",
                        issuer,
                        "--require-selected-person",
                        "--namespace",
                        domain,
                        "--team",
                        team,
                        "--cert-id",
                        owner_cert,
                        "--export",
                        str(owner_file),
                        "--json",
                    ],
                    capture=True,
                    env=person_env,
                ),
                expected_team,
                owner_cert,
                owner=(owner, issuer),
            )
            verify_export(
                setup.run(
                    [
                        "aweb",
                        "--identity-home",
                        resident_home,
                        "id",
                        "team",
                        "fetch-cert",
                        "--subject-id",
                        resident,
                        "--namespace",
                        domain,
                        "--team",
                        team,
                        "--cert-id",
                        resident_cert,
                        "--export",
                        str(resident_file),
                        "--json",
                    ],
                    capture=True,
                ),
                expected_team,
                resident_cert,
            )
            # The founder process sees only its own home and the two signed results.
            # Its existing approval reads the controlling terminal, outside stdin.
            setup.run(
                [
                    "aweb",
                    "org",
                    "apply",
                    "--home",
                    founder_home,
                    "--membership-evidence",
                    "-",
                ],
                evidence=read_handback(owner_file) + read_handback(resident_file),
            )
    except InterruptedError:
        if setup.signal is None:
            print("The local membership handoff was interrupted.", file=sys.stderr)
            return 1
        return 128 + setup.signal
    except subprocess.CalledProcessError as error:
        return error.returncode if error.returncode > 0 else 128 - error.returncode
    except (ValueError, OSError):
        print(
            "The protected membership handoff or export receipt could not be verified.",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

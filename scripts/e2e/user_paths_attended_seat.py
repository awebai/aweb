#!/usr/bin/env python3
"""The attended run's seat, in the lane's `cli` container, through the
installed pair (Bundle Entry's aweb and its framework bundle) and the lane's
own helpers. One stage per invocation, each writing its answer as JSON to
/work/attended/<stage>.json:

- install: the pair's own installer installs the run's archive, at the
  bundle digest the run is given, into a destination that does not exist.
- workspace: the deployment of the workspace the harness wrote, synced by
  the installed bundle, with a launch configuration whose executable never
  runs (the run spawns with --no-launch and itself acts as the seat's
  session), the host settings that need no person, and a spawn preview.
- counterpart: the run-owned second member of the customer's team, joined
  and admitted by the run-held team key (user_paths_aweb.joining and
  admitted), and connected.
- spawn: the host settings the person's steps produced (their id, the
  machine's import answer as the enrollment result, step 10's membership
  export), then the framework's own `spawn --no-launch`, which runs aweb.messaging's seat
  start; the answer keeps every step's result file.
- exchange: the seat's first mail to the counterpart, the counterpart's
  exact read of it, its reply, and the seat's exact read of the reply in the
  same conversation; and the seat's own chain verified by `aweb who`.

A product command that fails stops its stage: the stage records the command,
its exit and its output as the first failure, and exits 1.
"""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, "/work")
import user_paths_aweb as lane  # noqa: E402

PAIR = Path("/work/pair")
INSTALLED = Path("/work/pair-installed")
WORLD = Path("/work/attended-world.json")
STATE = Path("/work/attended/state.json")
FILES = Path("/work/attended")
OATS = Path("/work/oats")
DEPLOYMENT = OATS / "deployment"
SOUL = "seat"
LAUNCH = "no-harness"
NODE = "/usr/bin/node"
COUNTERPART = "counterpart"
# The step whose stdout is the machine's enrollment result: its own import
# of the person's response (user_paths_aweb.PERSON_STEPS).
MACHINE_IMPORT = "machine imports its certificate"
# The seat start's own limit is the kernel's 120 s hook; the spawn around it
# gets more.
SPAWN_TIMEOUT = 300


class Failed(Exception):
    """The first failing product command of a stage: the command, whether it
    exited or ran out of time, what it printed, and what its stage keeps."""

    def __init__(self, command, outcome, exit, stdout, stderr, **kept):
        super().__init__(command)
        self.record = dict(
            command=command,
            outcome=outcome,
            exit=exit,
            stdout=stdout,
            stderr=stderr,
            **kept,
        )


def printed(output):
    """What a command printed, as text: a timed-out run's partial output may
    be bytes."""
    if isinstance(output, bytes):
        return output.decode(errors="replace")
    return output or ""


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def receipt():
    return json.loads((PAIR / "build-receipt.json").read_text())


def installed():
    """The installed pair: its aweb and its framework bundle."""
    root = INSTALLED / receipt()["version"]
    return dict(root=root, aweb=root / "aweb", framework=root / "framework")


def world_env():
    return json.loads(WORLD.read_text())["env"]


def ran(command, argv, *, env=None, cwd=None, timeout=120, kept=dict):
    """argv run to completion. A nonzero exit or a run past timeout is the
    stage's failure, recorded with what the command printed and with kept(),
    what the stage keeps of what the command left, read after it stopped."""
    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            cwd=cwd,
            env=dict(os.environ, **(env or {})),
        )
    except subprocess.TimeoutExpired as expired:
        raise Failed(
            command,
            "timeout",
            None,
            printed(expired.stdout),
            printed(expired.stderr),
            timeout=timeout,
            **kept(),
        ) from expired
    if result.returncode != 0:
        raise Failed(
            command, "exited", result.returncode, result.stdout, result.stderr, **kept()
        )
    return result


def succeeded(command, result):
    """-> the stdout of a command that exited 0."""
    if result.returncode != 0:
        raise Failed(command, "exited", result.returncode, result.stdout, result.stderr)
    return result.stdout


def answered(command, result):
    return json.loads(succeeded(command, result))


def stage_answer(stage):
    """An earlier stage's answer, from the record main() wrote for it."""
    record = json.loads((FILES / f"{stage}.json").read_text())
    if not record.get("ok"):
        raise AssertionError(f"the {stage} stage did not succeed: {record}")
    return record["answer"]


def oats(*args, env=None, timeout=120):
    """The installed bundle's own CLI, run from the deployment."""
    return ran(
        "oats " + " ".join(args[:2]),
        [NODE, str(installed()["framework"] / "aweb-framework"), *args],
        env=env,
        cwd=DEPLOYMENT,
        timeout=timeout,
    )


def install():
    r = receipt()
    pair = installed()
    INSTALLED.mkdir(mode=0o700, exist_ok=True)
    done = ran(
        "aweb-release-pair install",
        [
            str(PAIR / r["installer"]),
            "install",
            str(PAIR / r["archive"]),
            str(pair["root"]),
            r["framework"]["bundle_sha256"],
        ],
    )
    version = ran("aweb version", [str(pair["aweb"]), "version"])
    return dict(
        root=str(pair["root"]),
        aweb=str(pair["aweb"]),
        aweb_sha256=sha256(pair["aweb"]),
        receipt_executable_sha256=r["executable_sha256"],
        bundle_sha256=r["framework"]["bundle_sha256"],
        source_revision=r["framework"]["source_revision"],
        installer_stdout=done.stdout,
        version=version.stdout.strip(),
    )


def settings_set(values):
    for key, value in values.items():
        oats("settings", "set", "aweb.messaging", key, value)


def workspace():
    world = json.loads(WORLD.read_text())
    inputs, machine = world["inputs"], world["machine"]
    pair = installed()
    DEPLOYMENT.mkdir(parents=True, exist_ok=True)
    (DEPLOYMENT / "oats-local.yaml").write_text(
        f"schemaVersion: 2\nworkspace: file://{OATS / 'host'}\n"
    )
    synced = oats("sync", "--json", timeout=300)
    (FILES / "launch-config.json").write_text(
        json.dumps(dict(harness="claude", executable="/bin/false")) + "\n"
    )
    oats("launch-config", "set", LAUNCH, "--file", str(FILES / "launch-config.json"))
    settings_set(
        dict(
            client_path=str(pair["aweb"]),
            client_sha256=sha256(pair["aweb"]),
            enrollment_identity_home=inputs["machine_home"],
            enrollment_id=machine["did_aw"],
            enrollment_domain=inputs["domain"],
            enrollment_registry_url=inputs["registry"],
            team_reader_home=inputs["machine_home"],
            team_admission_home=inputs["team_home"],
        )
    )
    preview = ran(
        "oats spawn --preview",
        [
            NODE,
            # The deployment is no organisation's, and aweb spawn refuses it.
            str(pair["framework"] / "bin" / "oats.mjs"),
            "spawn",
            SOUL,
            "first mail",
            "--launch-config",
            LAUNCH,
            "--preview",
            "--json",
        ],
        env=world["env"],
        cwd=DEPLOYMENT,
    )
    lock = json.loads((DEPLOYMENT / "oats-lock.json").read_text())
    return dict(
        sync=json.loads(synced.stdout),
        package=lock["packages"]["oats.framework"],
        preview=json.loads(preview.stdout),
    )


def team():
    """The customer's team as user_paths_aweb.team_owned answers it, from
    the world the harness made."""
    inputs = json.loads(WORLD.read_text())["inputs"]
    owner = ["--json", "--identity-home", inputs["team_home"]]
    return dict(
        owner=owner,
        root=[*owner, "id", "child", "--as-root", "--domain", inputs["domain"]],
        domain=inputs["domain"],
        team_id=inputs["team_id"],
    )


def counterpart():
    customer = team()
    home = str(lane.WORK / "aweb" / "attended-counterpart")
    member = lane.joining(customer, home, COUNTERPART)
    added = lane.admitted(customer, member)
    connected = lane.connect(home, customer["team_id"])
    return dict(
        home=home,
        alias=COUNTERPART,
        did=member["did"],
        team_id=customer["team_id"],
        certificate_id=added["certificate_id"],
        connected=connected,
    )


def kept_step(state, name):
    for step in state["steps"]:
        if step["name"] == name:
            return step
    raise AssertionError(f"the person steps kept no {name!r}")


def spawn():
    world = json.loads(WORLD.read_text())
    state = json.loads(STATE.read_text())
    inputs, keeps = world["inputs"], state["keeps"]
    enrollment = FILES / "enrollment-result.json"
    enrollment.write_text(kept_step(state, MACHINE_IMPORT)["stdout"])
    membership = Path(inputs["membership_file"])
    settings_set(
        dict(
            enrollment_person=keeps["person"],
            enrollment_result=str(enrollment),
            enrollment_result_sha256=sha256(enrollment),
            membership_handback=str(membership),
            membership_handback_sha256=sha256(membership),
        )
    )
    pair = installed()
    # A seat start that stops keeps its home, quarantined, with every step's
    # files: they are kept whether the spawn succeeded, failed or ran out of
    # time.
    spawned = ran(
        "oats spawn --no-launch",
        [
            NODE,
            # The deployment is no organisation's, and aweb spawn refuses it.
            str(pair["framework"] / "bin" / "oats.mjs"),
            "spawn",
            SOUL,
            "first mail",
            "--launch-config",
            LAUNCH,
            "--no-launch",
            "--json",
        ],
        env=world["env"],
        cwd=DEPLOYMENT,
        timeout=SPAWN_TIMEOUT,
        kept=lambda: dict(seat=seat_artifacts()),
    )
    return dict(seat_artifacts(), spawned=json.loads(spawned.stdout))


def seat_artifacts():
    """Every intent, result and registration file of the seat start, from
    the one instance home the spawn made."""
    homes = sorted((DEPLOYMENT / "agents" / SOUL / "instances").glob(f"{SOUL}-*"))
    if len(homes) != 1:
        return dict(instance_homes=[str(h) for h in homes])
    home = homes[0]
    artifacts = home / ".aweb-seat-binding-v1"
    files = {
        path.name: json.loads(path.read_text())
        for path in sorted(artifacts.glob("*.json"))
    }
    created = files.get("01-result.json") or {}
    instance = home / "instance.json"
    launch = json.loads(instance.read_text()).get("launch") if instance.exists() else {}
    return dict(
        instance=home.name,
        instance_home=str(home),
        seat_home=str(home / ".aweb-standing-seat"),
        seat_did=(created.get("seat") or {}).get("did_key"),
        files=files,
        launch=launch or {},
    )


def exchange():
    world = json.loads(WORLD.read_text())
    env = world["env"]
    seat_answer = stage_answer("spawn")
    other = stage_answer("counterpart")
    team_id = world["inputs"]["team_id"]
    seat = dict(
        home=seat_answer["seat_home"],
        alias=seat_answer["instance"],
        did=seat_answer["seat_did"],
        team_id=team_id,
        env=env,
    )
    counter = dict(
        home=other["home"], alias=other["alias"], did=other["did"], team_id=team_id
    )
    who = answered(
        "aweb who",
        lane.aweb("--json", "--identity-home", seat["home"], "who", env=env),
    )
    subject, body = "first mail", "first mail from the attended seat"
    sent = answered(
        "aweb mail send (seat)",
        lane.mail(
            seat,
            "send",
            "--to",
            counter["alias"],
            "--subject",
            subject,
            "--body-file",
            lane.body_file(body),
        ),
    )
    first, conversation = sent["message_id"], sent["conversation_id"]
    lane.exact_read(counter, seat, counter, first, conversation, subject, body)
    inbox = answered(
        "aweb mail inbox (counterpart)",
        lane.mail(counter, "inbox", "--show-all"),
    )
    received = next((m for m in inbox["messages"] if m["message_id"] == first), None)
    if received is None:
        raise AssertionError(f"the counterpart's inbox lacks {first}: {inbox}")
    # The counterpart's own verification of the first mail: its signed
    # envelope, verified against the run's registry for the sender's nearest
    # responsible human.
    envelope = FILES / "first-mail.envelope"
    envelope.write_text(
        succeeded(
            "aweb mail show --envelope (counterpart)",
            lane.aweb(
                "--identity-home",
                counter["home"],
                "mail",
                "show",
                "--message-id",
                first,
                "--envelope",
            ),
        )
    )
    verified = answered(
        "aweb verify (counterpart)",
        lane.aweb(
            "verify",
            str(envelope),
            "--registry",
            env["AWID_REGISTRY_URL"],
            "--json",
        ),
    )
    reply_body = body + "/reply"
    replied = answered(
        "aweb mail reply (counterpart)",
        lane.mail(counter, "reply", first, "--body-file", lane.body_file(reply_body)),
    )
    if replied["conversation_id"] != conversation:
        raise AssertionError(f"the reply went to {replied}, not {conversation}")
    lane.exact_read(
        seat,
        counter,
        seat,
        replied["message_id"],
        conversation,
        f"Re: {subject}",
        reply_body,
    )
    return dict(
        who=who,
        sent=sent,
        received=dict(
            from_did=received.get("from_did"),
            from_alias=received.get("from_alias"),
            verification_status=received.get("verification_status"),
            sender_membership=received.get("sender_membership"),
            # As carried by the message; the counterpart's verify of the envelope verifies it.
            id_chain=received.get("id_chain"),
        ),
        verified=verified,
        stored=lane.message_row(first),
        reply=replied,
        reply_stored=lane.message_row(replied["message_id"]),
    )


STAGES = dict(
    install=install,
    workspace=workspace,
    counterpart=counterpart,
    spawn=spawn,
    exchange=exchange,
)


def main(stage):
    # Install runs before the world, which otherwise makes this directory.
    FILES.mkdir(exist_ok=True)
    output = FILES / f"{stage}.json"
    try:
        answer = dict(stage=stage, ok=True, answer=STAGES[stage]())
    except Failed as failed:
        answer = dict(stage=stage, ok=False, failed=failed.record)
    except (AssertionError, subprocess.TimeoutExpired) as failed:
        answer = dict(stage=stage, ok=False, failed=dict(error=str(failed)))
    output.write_text(json.dumps(answer, indent=2) + "\n")
    print(json.dumps(dict(stage=stage, ok=answer["ok"])))
    return 0 if answer["ok"] else 1


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in STAGES:
        print("usage: attended-seat " + "|".join(STAGES))
        sys.exit(2)
    sys.exit(main(sys.argv[1]))

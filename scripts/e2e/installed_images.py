#!/usr/bin/env python3
"""The installed lane's images and reader, each built once from the candidate's committed tree.

    installed_images.py REPO OUT

REPO's HEAD is exported with `git archive` into OUT/source, and every build reads only that export: nothing from a
working tree. Built for linux/amd64, each by its source-owned recipe:
- awid: awid/Dockerfile.release, the registry's release builder;
- server: server/Dockerfile, the stock aweb server (case K);
- person: installed/person.Dockerfile, the person role's Secret Service and session bus;
- operator: installed/operator.Dockerfile over the export's awid, key-holder and mailbox-verifier (case m);
- machine: installed/machine.Dockerfile, the computer a person adds: node for the pair's framework and Hermes,
  which answers the started agent's mail (case k);
and founder-read (cli/go/aweb/cmd/founder-read), the independent reader, with Go.

Each image is named by the id its own build wrote (--iidfile), read back from the engine as that id and
linux/amd64; anything else stops the lane. The person image's whole installed-package table is copied out of
that image as soon as it is built (OUT/person-packages.tsv). OUT/images.json records the commit, each image's id,
recipe and platform, that table, and the reader's sha256. OUT must not exist.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
PLATFORM = "linux/amd64"
# The operator image's bases, as the verified case m operator build pinned them (linux/amd64 digests).
PYTHON_IMAGE = (
    "docker.io/library/python:3.12.10-slim-bookworm"
    "@sha256:97983fa8cc88343512862c62307159a82261c3528dc025f79e5a3f7af43e50b4"
)
UV_IMAGE = "ghcr.io/astral-sh/uv:0.9.22@sha256:1ffe3dc06d4a9a2116279620f21dd1fdb7e3c2b2ca80095010bde524c61dfabd"
# The machine image's bases: the framework container's node (framework/container/agent/Dockerfile), and the uv
# the Hermes stage installs Hermes with (scripts/e2e/user_paths_hermes.Dockerfile), by its index digest.
MACHINE_NODE_IMAGE = (
    "node:22-bookworm-slim"
    "@sha256:5ec23b7c622b00547753bc6ffd78085dd868a68aeb41c8e0a1418f033e13d96d"
)
MACHINE_UV_IMAGE = "ghcr.io/astral-sh/uv:0.11.32@sha256:df4cae8f3a96d175e2e5f992e597550000edbe78fdc2594d5cd8de1a217f504c"
# Hermes as the Hermes stage runs it: the Makefile's HERMES_SOURCE_SHA on the stage image's Python.
HERMES_SOURCE_SHA = "3b421578588243f920886e6fe79a6faa87ea026e"
HERMES_PYTHON = "3.14.6"
IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
BUILD_TIMEOUT = 1800


class BuildFailed(RuntimeError):
    """An image or the reader could not be built as recorded."""


def text_of(stream) -> str:
    if stream is None:
        return ""
    return (
        stream.decode("utf-8", errors="replace")
        if isinstance(stream, bytes)
        else stream
    )


def checked(run, argv, what, timeout=BUILD_TIMEOUT, log: Path | None = None, **kwargs):
    """ARGV run once, bounded; with LOG, its whole output and exit kept there whatever the outcome."""
    try:
        result = run(argv, capture_output=True, text=True, timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired as expired:
        if log is not None:
            log.write_text(
                f"argv: {json.dumps(argv)}\ncompletion: unknown (no answer within {expired.timeout}s)\n"
                f"--- stdout\n{text_of(expired.output)}--- stderr\n{text_of(expired.stderr)}",
                encoding="utf-8",
            )
        where = f" (partial output: {log})" if log is not None else ""
        raise BuildFailed(
            f"{what} gave no answer within {expired.timeout}s{where}; its completion is unknown"
        ) from expired
    if log is not None:
        log.write_text(
            f"argv: {json.dumps(argv)}\nexit: {result.returncode}\n--- stdout\n{result.stdout or ''}"
            f"--- stderr\n{result.stderr or ''}",
            encoding="utf-8",
        )
    if result.returncode:
        where = f" (whole output: {log})" if log is not None else ""
        raise BuildFailed(
            f"{what} exited {result.returncode}{where}: {(result.stderr or '').strip()[-400:]}"
        )
    return result


def build(
    name: str, dockerfile: Path, context: Path, out: Path, run, build_args=()
) -> dict:
    iid = out / f"{name}.iid"
    argv = [
        "docker",
        "build",
        "--platform",
        PLATFORM,
        "--iidfile",
        str(iid),
        "-f",
        str(dockerfile),
    ]
    for arg in build_args:
        argv += ["--build-arg", arg]
    checked(
        run,
        [*argv, str(context)],
        f"the {name} image build",
        log=out / f"{name}.build.log",
    )
    image_id = iid.read_text(encoding="ascii").strip()
    if not IMAGE_ID.fullmatch(image_id):
        raise BuildFailed(f"the {name} build wrote {image_id!r}, not one image id")
    shown = checked(
        run,
        [
            "docker",
            "image",
            "inspect",
            "--format",
            "{{.Id}} {{.Os}}/{{.Architecture}}",
            image_id,
        ],
        f"the {name} image inspect",
        timeout=120,
    ).stdout.split()
    if shown != [image_id, PLATFORM]:
        raise BuildFailed(
            f"the {name} image reads back as {shown}, not {image_id} {PLATFORM}"
        )
    return {
        "image_id": image_id,
        "platform": PLATFORM,
        "recipe": str(dockerfile.relative_to(out)),
        "recipe_sha256": hashlib.sha256(dockerfile.read_bytes()).hexdigest(),
        "build_args": list(build_args),
    }


def export(repo: Path, commit: str, paths: list[str], into: Path, run) -> None:
    into.mkdir(parents=True)
    archive = into.parent / f"{into.name}.tar"
    checked(
        run,
        [
            "git",
            "-C",
            str(repo),
            "archive",
            "--format=tar",
            "-o",
            str(archive),
            commit,
            *paths,
        ],
        f"git archive of {commit}",
        timeout=600,
    )
    checked(
        run,
        ["tar", "-xf", str(archive), "-C", str(into)],
        "the export's unpacking",
        timeout=600,
    )


def bounded(run, deadline, clock):
    """RUN with every call's timeout cut to what is left before DEADLINE; no call starts once it has passed."""
    if deadline is None:
        return run

    def call(argv, timeout, **kwargs):
        left = deadline - clock.monotonic()
        if left <= 0:
            raise BuildFailed(f"the lane's deadline passed before {argv[:2]}")
        return run(argv, timeout=min(timeout, left), **kwargs)

    return call


# The packages the person recipe asks apt for; its whole installed table, with whatever versions apt resolved and
# their dependencies, is read back from the built image.
PERSON_PACKAGES = (
    "gnome-keyring",
    "libsecret-tools",
    "dbus-user-session",
    "dbus",
    "ca-certificates",
)
READER_TIMEOUT = 120


def package_table(text: str) -> list[list[str]]:
    """dpkg-query's package, version and architecture rows; anything else is not a table."""
    rows = [line.split("\t") for line in text.splitlines()]
    if not rows or any(len(row) != 3 or not all(row) for row in rows):
        raise BuildFailed(
            "the person image's package table is empty or has a malformed row"
        )
    missing = sorted(set(PERSON_PACKAGES) - {row[0] for row in rows})
    if missing:
        raise BuildFailed(f"the person image's package table lacks {missing}")
    return rows


def person_packages(image_id: str, out: Path, run, environ) -> dict:
    """The person image's installed-package table, copied from a container of exactly that image that is created
    and never started. It carries the gate run's own label (AWEB_CANDIDATE_RESOURCE_LABEL), so the gate's cleanup
    removes it even if this process cannot, and a private label of its own; both are recorded before it exists.
    Whatever happens once its ownership is recorded, its removal and its absence are each attempted, within the
    lane's same budget, and a failure that is not the read's own becomes the lane's failure."""
    run_label = environ.get("AWEB_CANDIDATE_RESOURCE_LABEL", "")
    if not run_label:
        raise BuildFailed(
            "AWEB_CANDIDATE_RESOURCE_LABEL is unset: the person package reader would have no surviving cleanup"
            " owner, so it is not created"
        )
    name = "aweb-installed-person-packages-" + secrets.token_hex(6)
    reader = f"aweb.installed.reader={name}"
    labels = [f"aweb.candidate-gate={run_label}", reader]
    (out / "person-packages.owner.json").write_text(
        json.dumps({"name": name, "labels": labels}) + "\n", encoding="utf-8"
    )
    kept = out / "person-packages.tsv"
    failure, record = None, None
    try:
        create = ["docker", "create", "--name", name]
        for label in labels:
            create += ["--label", label]
        checked(
            run,
            [*create, "--platform", PLATFORM, "--network", "none", image_id],
            "the person package reader's create",
            timeout=READER_TIMEOUT,
            log=out / "person-packages.create.log",
        )
        checked(
            run,
            ["docker", "cp", f"{name}:/etc/person-packages.tsv", str(kept)],
            "the person package table's copy",
            timeout=READER_TIMEOUT,
            log=out / "person-packages.cp.log",
        )
        text = kept.read_text(encoding="utf-8") if kept.exists() else ""
        record = {
            "file": kept.name,
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "table": package_table(text),
        }
    except BuildFailed as failed:
        failure = failed
    except Exception as error:
        failure = BuildFailed(
            f"the person package read failed: {type(error).__name__}: {error}"
        )
        failure.__cause__ = error
    left = reader_removed(name, reader, out, run)
    if failure is not None:
        raise BuildFailed(f"{failure}; {left}" if left else str(failure)) from failure
    if left:
        raise BuildFailed(left)
    return record


def reader_removed(name: str, label: str, out: Path, run) -> str | None:
    """None once the reader is gone by its label, else why its absence is not established. The removal and the
    absence readback are each attempted whatever the other did."""
    try:
        checked(
            run,
            ["docker", "rm", "-f", name],
            "the person package reader's removal",
            timeout=READER_TIMEOUT,
            log=out / "person-packages.rm.log",
        )
    except Exception:
        pass
    try:
        shown = checked(
            run,
            [
                "docker",
                "ps",
                "-a",
                "--filter",
                f"label={label}",
                "--format",
                "{{.Names}}",
            ],
            "the person package reader's absence readback",
            timeout=READER_TIMEOUT,
            log=out / "person-packages.absence.log",
        ).stdout.split()
    except Exception as failed:
        return f"the person package reader {name}'s absence is unknown: {failed}"
    return (
        f"the person package reader {name} remains after its removal" if shown else None
    )


def build_all(
    repo: Path,
    out: Path,
    run=subprocess.run,
    deadline: float | None = None,
    clock=time,
    environ=os.environ,
) -> dict:
    run = bounded(run, deadline, clock)
    out.mkdir(parents=True)
    commit = checked(
        run,
        ["git", "-C", str(repo), "rev-parse", "--verify", "HEAD^{commit}"],
        "the candidate's HEAD",
        timeout=60,
    ).stdout.strip()
    source = out / "source"
    export(repo, commit, [], source, run)
    operator = out / "operator"
    export(
        repo,
        commit,
        ["awid", "key-holder", "mailbox-verifier"],
        operator / "source",
        run,
    )
    shutil.copyfile(
        source / "scripts" / "e2e" / "installed" / "operator.Dockerfile",
        operator / "Dockerfile",
    )
    person = out / "person"
    person.mkdir()
    shutil.copyfile(
        source / "scripts" / "e2e" / "installed" / "person.Dockerfile",
        person / "Dockerfile",
    )
    machine = out / "machine"
    machine.mkdir()
    shutil.copyfile(
        source / "scripts" / "e2e" / "installed" / "machine.Dockerfile",
        machine / "Dockerfile",
    )
    built = {
        "awid": build("awid", source / "awid" / "Dockerfile.release", source, out, run),
        "server": build("server", source / "server" / "Dockerfile", source, out, run),
        "person": build("person", person / "Dockerfile", person, out, run),
    }
    built["person"]["packages"] = person_packages(
        built["person"]["image_id"], out, run, environ
    )
    built |= {
        "operator": build(
            "operator",
            operator / "Dockerfile",
            operator,
            out,
            run,
            build_args=(f"PYTHON_IMAGE={PYTHON_IMAGE}", f"UV_IMAGE={UV_IMAGE}"),
        ),
        "machine": build(
            "machine",
            machine / "Dockerfile",
            machine,
            out,
            run,
            build_args=(
                f"NODE_IMAGE={MACHINE_NODE_IMAGE}",
                f"UV_IMAGE={MACHINE_UV_IMAGE}",
                f"HERMES_SOURCE_SHA={HERMES_SOURCE_SHA}",
                f"HERMES_PYTHON={HERMES_PYTHON}",
            ),
        ),
    }
    reader = out / "founder-read"
    checked(
        run,
        ["go", "build", "-trimpath", "-o", str(reader), "./aweb/cmd/founder-read"],
        "the founder-read build",
        cwd=source / "cli" / "go",
        env={**os.environ, "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64"},
    )
    tree = checked(
        run,
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{commit}^{{tree}}"],
        "the candidate's tree",
        timeout=60,
    ).stdout.strip()
    record = {
        "commit": commit,
        "source_tree": tree,
        "images": built,
        "founder_read": {
            "path": str(reader),
            "sha256": hashlib.sha256(reader.read_bytes()).hexdigest(),
        },
    }
    (out / "images.json").write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8"
    )
    return record


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: installed_images.py REPO OUT")
    print(
        json.dumps(build_all(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()))
    )

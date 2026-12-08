#!/usr/bin/env python3
"""The installed lane's images and reader, each built once from the candidate's committed tree.

    installed_images.py REPO OUT

REPO's HEAD is exported with `git archive` into OUT/source, and every build reads only that export: nothing from a
working tree. Built for linux/amd64, each by its source-owned recipe:
- awid: awid/Dockerfile.release, the registry's release builder;
- server: server/Dockerfile, the stock aweb server (case K);
- person: installed/person.Dockerfile, the person role's Secret Service and session bus;
- operator: installed/operator.Dockerfile over the export's awid, key-holder and mailbox-verifier (case m);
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


def person_packages(image_id: str, out: Path, run) -> dict:
    """The person image's installed-package table, copied from a container of exactly that image that is created
    and never started. Its name and label are recorded before it exists; whatever happens, it is removed and its
    absence read back by label, within the lane's same budget, so a failed or timed-out read leaves nothing behind
    or says that its absence is unknown."""
    name = "aweb-installed-person-packages-" + secrets.token_hex(6)
    label = f"aweb.installed.reader={name}"
    (out / "person-packages.owner.json").write_text(
        json.dumps({"name": name, "label": label}) + "\n", encoding="utf-8"
    )
    kept = out / "person-packages.tsv"
    failure, record = None, None
    try:
        checked(
            run,
            [
                "docker",
                "create",
                "--name",
                name,
                "--label",
                label,
                "--platform",
                PLATFORM,
                "--network",
                "none",
                image_id,
            ],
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
    left = reader_removed(name, label, out, run)
    if failure is not None:
        raise BuildFailed(f"{failure}; {left}" if left else str(failure)) from failure
    if left:
        raise BuildFailed(left)
    return record


def reader_removed(name: str, label: str, out: Path, run) -> str | None:
    """None once the reader is gone by its label, else why its absence is not established."""
    try:
        checked(
            run,
            ["docker", "rm", "-f", name],
            "the person package reader's removal",
            timeout=READER_TIMEOUT,
            log=out / "person-packages.rm.log",
        )
    except BuildFailed:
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
    except BuildFailed as failed:
        return f"the person package reader {name}'s absence is unknown: {failed}"
    return (
        f"the person package reader {name} remains after its removal" if shown else None
    )


def build_all(
    repo: Path, out: Path, run=subprocess.run, deadline: float | None = None, clock=time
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
    built = {
        "awid": build("awid", source / "awid" / "Dockerfile.release", source, out, run),
        "server": build("server", source / "server" / "Dockerfile", source, out, run),
        "person": build("person", person / "Dockerfile", person, out, run),
    }
    built["person"]["packages"] = person_packages(built["person"]["image_id"], out, run)
    built |= {
        "operator": build(
            "operator",
            operator / "Dockerfile",
            operator,
            out,
            run,
            build_args=(f"PYTHON_IMAGE={PYTHON_IMAGE}", f"UV_IMAGE={UV_IMAGE}"),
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

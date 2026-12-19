"""Run in the guest as root, before any step: load the admitted image and prove what was loaded.

`python3 image_load.py SPEC SPEC_SHA256 NAME ARCHIVE OUT LOG`

The archive is the run-owned copy of the spec's images.NAME, uploaded read-only.
Nothing is loaded unless the shipped spec is the admitted one and the archive
is the admitted bytes. The guest's image store must be containerd's: there a
loaded image's immutable ID is the digest of the manifest the layout names,
which the host has already read down to its config and layers. The load
selects the spec's platform. Every readback names that digest, never the
reference the load printed: the image's ID must be it, and the
platform-selected image's ID and descriptor must be that same manifest, so
its config is the one the host read. An engine that shows no
platform-selected descriptor cannot prove this and is refused. The selected
image's OS, architecture and revision label are checked too. Nothing is
pulled.

OUT is written, read-only, only when every check holds: it is what the steps
read. LOG and stdout always carry the record, its error included.
"""

import hashlib
import json
import os
import subprocess
import sys

CONTAINERD_STORE = ["driver-type", "io.containerd.snapshotter.v1"]
REVISION_LABEL = "org.opencontainers.image.revision"
MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


class Problem(Exception):
    pass


def top(entry):
    """The digest of the image the archive's layout names: the Cloud export's index, else the export's manifest."""
    return entry.get("index", entry["manifest"])


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def run(argv):
    result = subprocess.run(argv, capture_output=True, text=True)
    return result.returncode, result.stdout, result.stderr


def docker_json(docker, argv):
    code, stdout, stderr = docker(argv)
    if code:
        raise Problem(f"{' '.join(argv[:3])} failed (exit {code}): {stderr.strip()}")
    return json.loads(stdout)


def load(record, spec_path, spec_sha256, name, archive, docker):
    with open(spec_path, "rb") as f:
        text = f.read()
    shipped = "sha256:" + hashlib.sha256(text).hexdigest()
    if shipped != spec_sha256:
        raise Problem(f"the shipped spec is {shipped}, not the admitted {spec_sha256}")
    entry = json.loads(text)["images"][name]
    expected = top(entry)
    platform = entry["platform"]
    record.update(
        top=expected,
        manifest=entry["manifest"],
        config=entry["config"],
        platform=platform,
        expected_revision=entry["revision"],
    )
    received = file_sha256(archive)
    record["archive_sha256"] = received
    if received != entry["archive_sha256"]:
        raise Problem(
            f"the archive is {received}, not the admitted {entry['archive_sha256']}"
        )
    record["qualified_by"] = {
        k: entry[k]
        for k in ("run_id", "receipt_sha256", "spec_sha256", "step", "artifact")
    }

    code, stdout, stderr = docker(
        ["docker", "version", "--format", "{{.Server.Version}} {{.Server.APIVersion}}"]
    )
    record["docker"] = {"version": stdout.strip() if code == 0 else None}
    store = docker_json(
        docker, ["docker", "info", "--format", "{{json .DriverStatus}}"]
    )
    record["docker"]["driver_status"] = store
    if CONTAINERD_STORE not in (store or []):
        raise Problem(
            f"the guest's image store is {store}, not containerd's: "
            "the platform-selected load of the retained layout needs it"
        )

    code, stdout, stderr = docker(
        ["docker", "image", "load", "--platform", platform, "--input", archive]
    )
    record["load_output"] = stdout
    if code:
        raise Problem(f"docker image load failed (exit {code}): {stderr.strip()}")
    loaded = [
        line.split(": ", 1)[1].strip()
        for line in stdout.splitlines()
        if line.startswith(("Loaded image: ", "Loaded image ID: "))
    ]
    if len(loaded) != 1:
        raise Problem(f"docker image load reported {loaded}, not exactly one image")
    record["loaded"] = loaded[0]

    image = docker_json(
        docker, ["docker", "image", "inspect", "--format", "{{json .}}", expected]
    )
    record["id"] = image.get("Id")
    record["repo_tags"] = image.get("RepoTags")
    if record["id"] != expected:
        raise Problem(
            f"the loaded image's immutable id is {record['id']}, not the admitted {expected}"
        )
    selected = docker_json(
        docker,
        [
            "docker",
            "image",
            "inspect",
            "--platform",
            platform,
            "--format",
            "{{json .}}",
            expected,
        ],
    )
    labels = (selected.get("Config") or {}).get("Labels") or {}
    record.update(
        platform_id=selected.get("Id"),
        descriptor=selected.get("Descriptor"),
        os=selected.get("Os"),
        architecture=selected.get("Architecture"),
        revision=labels.get(REVISION_LABEL),
    )
    if record["platform_id"] != entry["manifest"]:
        raise Problem(
            f"the {platform} platform-selected image is {record['platform_id']}, "
            f"not the admitted manifest {entry['manifest']}"
        )
    descriptor = record["descriptor"]
    if not isinstance(descriptor, dict):
        raise Problem(
            "the guest's Docker shows no platform-selected descriptor: it cannot prove "
            "the selected image is the admitted manifest and its config"
        )
    if (
        descriptor.get("digest") != entry["manifest"]
        or descriptor.get("mediaType") not in MANIFEST_TYPES
    ):
        raise Problem(
            f"the {platform} platform-selected descriptor is {descriptor}, "
            f"not the admitted manifest {entry['manifest']}"
        )
    if f"{record['os']}/{record['architecture']}" != platform:
        raise Problem(
            f"the loaded {platform} image is {record['os']}/{record['architecture']}"
        )
    if record["revision"] != entry["revision"]:
        raise Problem(
            f"the loaded image's revision is {record['revision']}, not {entry['revision']}"
        )


def main(argv=None, docker=run, out=sys.stdout):
    spec_path, spec_sha256, name, archive, out_path, log_path = (
        sys.argv[1:] if argv is None else argv
    )
    record = {"name": name, "spec_sha256": spec_sha256, "error": None}
    try:
        load(record, spec_path, spec_sha256, name, archive, docker)
    except Problem as problem:
        record["error"] = str(problem)
    except Exception as error:
        record["error"] = f"{type(error).__name__}: {error}"
    text = json.dumps(record, indent=2) + "\n"
    with open(log_path, "w") as f:
        f.write(text)
    if record["error"] is None:
        with open(out_path, "w") as f:
            f.write(text)
        os.chmod(out_path, 0o444)
    out.write(text)
    return 0 if record["error"] is None else 1


if __name__ == "__main__":
    sys.exit(main())

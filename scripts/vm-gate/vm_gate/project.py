"""One project's full gate for its release command, with one flat receipt.

`vm-gate run --project aweb|ac|aweb-cloud|servers --repo PATH --sha S --intent train
--machine M --receipt R` runs one suite on one machine:

- aweb: aweb's candidate gate at S, a fast-forward of aweb's main, from the
  local checkout, with S as the guest's main (branch scope), since S lands
  only after this gate. With --files, the release command's built files go into
  the guest; the gate installs their server wheel under test, and after the
  gate the guest rebuilds them from S. Green needs the suite green, the
  rebuild equal to the files and each server container holding the wheel.
- ac: Cloud's gate at S from the local checkout, shipped as a bundle. With
  --image (the image index) the controller resolves its amd64 member and the
  guest runs `make release-gate` on that member with the index as its release
  image, with --aweb-source as the aweb commit its journeys build; without
  it, `make gate GATE_STAGES=all`. The commit Cloud's gate built is the
  aweb-built-head line of its own inputs.tsv (git rev-parse HEAD of the tree
  its journeys built), never the input copied. Either way green needs every
  stage PASSED in Cloud's own summary.tsv; a missing row is red.
- aweb-cloud: the pilot, on ac's path with its own facts (release.CLOUD_PROJECTS):
  `make release-gate RELEASE_IMAGE=<index>` with its RELEASE_IMAGE_* names, or
  bare `make gate`; no Hermes key; --aweb-source optional. Green needs every
  row of its summary.tsv PASSED and its four stages present.
- servers: the steps of one reviewed spec (--steps) in one guest, each with its
  own checkout of an author's bundle, its user, its expected exit and the
  evidence it must show (servers.py, servers_run.py). --repo and --sha are the
  spec's servers bundle and its commit. Green needs every source checked out at
  its commit, every step's verdict passed and the registry removed.

Every outcome, refusals included, writes the receipt. Every digest in it is
sha256:<hex>.
"""

import json
import re
import sys
import uuid
from functools import partial
from pathlib import Path
from types import SimpleNamespace

from . import images, release, servers
from .config import load, select_manifest, select_target
from .errors import Infrastructure, Refused
from .executor import LOGS, Executor
from .release import GUEST_FILES, Q
from .signals import handling
from .source import git, prepare

PROJECTS = ("aweb", "ac", "aweb-cloud", "servers")
SHA = re.compile(r"[0-9a-f]{40}")
GREEN, RED, REFUSED, INFRASTRUCTURE = 0, 1, 2, 70


def prefixed(files):
    """The launcher's bare hex digests, as every receipt field carries them."""
    return {name: "sha256:" + digest for name, digest in files.items()}


def founder_diagnostic(args):
    return getattr(args, "diagnostic", None) == "hosted-founder"


def admit(args):
    """Refuse before any machine is touched; only the named founder diagnostic is partial."""
    if founder_diagnostic(args):
        if args.project != "aweb-cloud" or args.intent != "branch":
            raise Refused("hosted-founder is only an aweb-cloud branch diagnostic")
        if (
            args.image
            or args.image_archive
            or args.files
            or args.aweb_source
            or not args.pair
            or not args.sink_repo
        ):
            raise Refused(
                "hosted-founder needs source, sink and installed pair; no release inputs"
            )
    elif args.intent != "train":
        raise Refused("a project receipt is a full gate: pass --intent train")
    if args.stages or args.command or args.target or args.type:
        raise Refused(
            "--project runs the full gate on --machine: drop --stages, --command, --target and --type"
        )
    if not args.machine:
        raise Refused("--project needs --machine")
    if not SHA.fullmatch(args.sha):
        raise Refused("--sha must be a full lowercase commit SHA")
    if args.project != "servers" and args.steps:
        raise Refused("--steps is the servers project's input")
    journeys_project = (
        args.project in release.CLOUD_PROJECTS
        and release.CLOUD_PROJECTS[args.project].journeys
    )
    if args.sink_repo and not journeys_project:
        raise Refused(
            "--sink-repo is the mail sink of aweb-cloud's journeys stage, not this project's input"
        )
    if (args.pair or args.pair_receipt_sha256) and not journeys_project:
        raise Refused(
            "--pair is the installed client of aweb-cloud's journeys stage, not this project's input"
        )
    if bool(args.pair) != bool(args.pair_receipt_sha256):
        raise Refused("--pair and --pair-receipt-sha256 go together")
    if args.project == "servers":
        if args.files or args.image or args.image_archive or args.aweb_source:
            raise Refused(
                "--files, --image and --aweb-source are aweb's and Cloud's inputs, not servers'"
            )
        if not args.steps:
            raise Refused("--project servers needs --steps, the reviewed spec")
    elif args.project == "aweb":
        if args.image or args.image_archive or args.aweb_source:
            raise Refused("--image and --aweb-source are Cloud's inputs, not aweb's")
    else:
        cloud = release.CLOUD_PROJECTS[args.project]
        if args.files:
            raise Refused(
                "--files is aweb's input: Cloud installs aweb from PyPI per its lock"
            )
        if args.image_archive and not args.image:
            raise Refused("--image-archive is the export of the image --image names")
        if args.image and not release.IMAGE.fullmatch(args.image):
            raise Refused("--image must be <repository>@sha256:<index>")
        if (
            args.image
            and release.IMAGE.fullmatch(args.image)["repository"] != cloud.repository
        ):
            raise Refused(f"--image for {args.project} must name {cloud.repository}")
        if args.aweb_source and not cloud.attests_aweb_source:
            raise Refused(
                f"{args.project}'s gate builds no aweb, so it cannot attest --aweb-source"
            )
        if args.aweb_source and not args.image:
            raise Refused(
                "--aweb-source pins a release's aweb; a train gate builds none to attest"
            )
        if args.image and cloud.aweb_source_required and not args.aweb_source:
            raise Refused(
                "--image needs --aweb-source, the aweb commit the journeys build"
            )
        if args.aweb_source and not SHA.fullmatch(args.aweb_source):
            raise Refused("--aweb-source must be a full lowercase commit SHA")


def aweb_script(sha, files, *, logs=LOGS, files_dir=GUEST_FILES):
    """aweb's gate at S, then a rebuild of the files from S; the suite's exit is kept apart."""
    suite = logs + "/release/aweb"
    projects = sorted(
        {
            release.AWEB_PROJECTS[prefix]
            for name in files
            for prefix in release.AWEB_PROJECTS
            if name.startswith(prefix)
        }
    )
    rebuild = "\n".join(
        f"uv build --quiet --wheel --sdist --out-dir {Q(suite + '/rebuilt')} {Q(project)} || status=1"
        for project in projects
    )
    exports = f"export AWEB_CANDIDATE_RELEASE_FILES={Q(files_dir)}\n" if files else ""
    return f"""set -u
mkdir -p {Q(suite + "/rebuilt")}
{{ uname -m; docker info --format '{{{{.Architecture}}}}'; }} > {Q(logs + "/release/host-architecture")} 2>/dev/null
test "$(git rev-parse HEAD)" = {Q(sha)} || exit 70
{exports}make candidate-gate > {Q(suite + "/gate-output.log")} 2>&1
status=$?
printf '%s\\n' "$status" > {Q(suite + "/exit")}
{rebuild}
python3 -c 'import hashlib, json, pathlib, sys; d = pathlib.Path(sys.argv[1]); print(json.dumps({{p.name: "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(d.iterdir())}}, sort_keys=True))' {Q(suite + "/rebuilt")} > {Q(suite + "/rebuilt.json")}
exit "$status"
"""


class FilesExecutor(Executor):
    """The guest executor with the release command's built files placed before the gate."""

    def __init__(self, config, directory, source, command, provider, *, files):
        super().__init__(config, directory, source, command, provider)
        self.files = files

    def prepare(self, server, timeout):
        super().prepare(server, timeout)
        self.run(
            f"install -d -m 0755 -o root -g root {GUEST_FILES}",
            "release-files-directory",
        )
        for path in self.files:
            self.upload(path, GUEST_FILES + "/" + Path(path).name, mode="0444")


def at_most_one(paths, what):
    """The path a run produced, or None. A green suite without it is red: the proof did not run."""
    if len(paths) > 1:
        raise Infrastructure(f"the run holds {len(paths)} {what}, not one")
    return paths[0] if paths else None


def installed_wheels(evidence, sha):
    """What each server container held, as the journey read it inside the container."""
    path = at_most_one(
        sorted(
            (Path(evidence) / "tmp").glob(
                f"aweb-candidate-gate-{sha}-*/release-wheels.json"
            )
        ),
        "release wheel records",
    )
    return json.loads(path.read_text()) if path else None


def cloud_inputs(evidence, sha, cloud=release.CLOUD_PROJECTS["ac"]):
    """Cloud's gate's own record: the HEAD of the aweb tree its journeys built, and the locked tag.

    Only the aweb-built-head line counts as built; the lock-source line is the input."""
    path = at_most_one(
        sorted(
            (Path(evidence) / "tmp").glob(f"{cloud.evidence_prefix}{sha}*/inputs.tsv")
        ),
        "Cloud gate input records",
    )
    if path is None:
        return None, None
    rows = dict(
        line.split("\t", 1) for line in path.read_text().splitlines() if "\t" in line
    )
    return rows.get("aweb-built-head"), rows.get("aweb-lock-tag")


def exit_code(record):
    """Green only when the suite passed and everything the receipt checks holds."""
    classification = record["vm_gate"]["infrastructure"]
    if classification == "refused":
        return REFUSED
    if classification is not None or record.get("suite_exit") is None:
        return INFRASTRUCTURE
    # A servers runner exits 1 when it or its collector fails; that is not a failed rehearsal.
    if record["project"] == "servers" and servers.infrastructure(record):
        return INFRASTRUCTURE
    # A gate that reports its own refusal or infrastructure fault keeps it.
    if record.get("suite_classification") == "refused":
        return REFUSED
    if record.get("suite_classification") == "infrastructure":
        return INFRASTRUCTURE
    if record["suite_exit"] != 0:
        return RED
    if record["project"] == "aweb" and record.get("files"):
        if record.get("rebuilt_files") != record["files"]:
            return RED
        wheels = record.get("installed_wheels") or {}
        for service in ("aweb-alpha", "aweb-beta"):
            server = wheels.get(service) or {}
            name = server.get("wheel")
            if not (name and name.endswith(".whl") and name in record["files"]):
                return RED
            if server.get("container_wheel_sha256") != record["files"][name]:
                return RED
    if record["project"] == "servers" and not servers.green(record):
        return RED
    if record["project"] in release.CLOUD_PROJECTS:
        if (
            record.get("aweb_source")
            and record.get("aweb_source_built") != record["aweb_source"]
        ):
            return RED
        stages = record.get("stages")
        if stages is not None and any(
            verdict != "PASSED" for verdict in stages.values()
        ):
            return RED
    return GREEN


def project_job(args, *, factory=None, out=None):
    out = out or sys.stdout
    launcher = Path(__file__).resolve().parents[3]
    record = {
        "project": args.project,
        "sha": args.sha,
        "intent": args.intent,
        "machine": args.machine,
        "command": None,
        "suite_exit": None,
        "evidence": None,
        "vm_gate": {"exit": None, "infrastructure": None, "error": None},
    }
    directory = None
    if founder_diagnostic(args):
        record.update(
            kind="hosted-founder-diagnostic",
            scope="diagnostic",
            diagnostic="hosted-founder",
            release_qualified=False,
            requested_stages=["image", "founder"],
        )
    try:
        admit(args)
        if not args.config:
            raise Refused("external --config or VM_GATE_CONFIG is required")
        repo = Path(args.repo).resolve()
        if args.project == "aweb":
            config = load(args.config, repo)
        else:
            # Cloud's guest takes its aweb source from the operator's aweb repository.
            config = load(args.config, launcher)
            config = load(args.config, Path(config.get("repo") or launcher).resolve())
        platform, backend = release.check_machine(args.machine, config)
        machine = config[args.machine]
        timeout = machine.get("release_timeout_seconds")
        if type(timeout) is not int or timeout <= 0:
            raise Refused(
                f"operator config needs {args.machine}.release_timeout_seconds"
            )
        if backend == "native":
            if args.project in ("aweb", "aweb-cloud", "servers"):
                raise Refused(
                    f"{args.project}'s gate runs in a guest; {args.machine} is native"
                )
            if not machine.get("root"):
                raise Refused(f"operator config needs {args.machine}.root for its jobs")
        files = release.built_files(args.files)
        record.update(machine_platform=platform, timeout_seconds=timeout)
        target = key = None
        if args.project == "aweb":
            record.update(files=prefixed(files), command="make candidate-gate")
        elif args.project == "servers":
            spec = servers.admit(
                args.steps,
                repo,
                args.sha,
                config.get("servers_root_specs", []),
                config.get("state_root"),
                config.get("servers_cloud_indexes", []),
            )
            record.update(
                command=servers.command(spec["spec_sha256"], spec["root"]),
                spec=str(Path(args.steps).resolve()),
                spec_sha256=spec["spec_sha256"],
                root=spec["root"],
                sources=spec["sources"],
            )
        else:
            cloud = release.CLOUD_PROJECTS[args.project]
            key = (
                release.hermes_key(config.get("hermes_key_file"))
                if cloud.hermes
                else None
            )
            record.update(
                release.cloud_main(repo, args.sha, gate=not args.image, name=cloud.name)
            )
            record["command"] = (
                cloud.release_command(args.image) if args.image else cloud.gate_command
            )
            record["aweb_source"] = args.aweb_source
            if founder_diagnostic(args):
                release.require_founder_selector(repo, args.sha)
                record["command"] = "GATE_STAGES='image founder' " + cloud.gate_command
            if cloud.journeys:
                sink = journeys_sink(args, repo)
                record["journeys"] = sink and {
                    "repository": str(Path(args.sink_repo).resolve()),
                    "file": sink["file"],
                    "commit": sink["commit"],
                    "file_sha256": "sha256:" + sink["sha256"],
                }
                record["installed_pair"] = installed_pair(args, repo, record, platform)
        run_id = "vm-" + uuid.uuid4().hex
        record["run_id"] = run_id
        if record.get("installed_pair"):
            record["installed_pair"]["private_directory"] = (
                release.PRIVATE_PREFIX + run_id
            )
        directory = Path(config["state_root"]) / "runs" / run_id
        directory.mkdir(parents=True, mode=0o700)
        if args.project == "servers":
            # Each image's run-owned copy is frozen and read back before any machine exists.
            record["images"] = images.stage(spec["images"], directory)
        if backend != "native":
            target = SimpleNamespace(
                target=backend,
                type=machine.get("server_type", "ccx43")
                if backend == "hetzner"
                else None,
                stages=None,
                timeout=timeout,
                intent=args.intent,
            )
            select_target(target, config)
            select_manifest(config, target.target)
        if args.project == "aweb":
            # Branch scope makes S the guest's main, as the release job's aweb
            # suite has it: the full gate refuses a head off the guest's main,
            # and S lands only after this gate. Landing unchanged needs S to be
            # a fast-forward of real main, checked here before boot.
            source = prepare(
                repo,
                args.sha,
                directory,
                observed=config["manifest"]["observed"],
                intent="branch",
                lock_root=config["state_root"],
            )
            if not source["main_is_ancestor"]:
                raise Refused(
                    f"origin/main {source['real_main']} is not in {args.sha}'s history: "
                    "S must land unchanged as a fast-forward"
                )
            record["source_scope"] = source["scope"]
            config["repo"] = str(repo)
            runtime = (factory or release_runtime_factory())(
                config=config,
                directory=directory,
                source=source,
                command=aweb_script(args.sha, files),
                args=target,
                run_id=run_id,
                executor_factory=partial(
                    FilesExecutor, files=[Path(args.files) / name for name in files]
                ),
            )
        elif args.project == "servers":
            runtime = servers_runtime(
                config, launcher, directory, target, run_id, spec, factory
            )
        else:
            runtime, image = cloud_runtime(
                args,
                record,
                config,
                backend,
                machine,
                target,
                directory,
                run_id,
                key,
                launcher,
                timeout,
                factory,
            )
            if image:
                # Every digest in the receipt is the bare sha256:<hex>: the
                # index's digest, not the reference it was named by.
                record["image"] = {
                    "index": release.IMAGE.fullmatch(image["image"])["index"],
                    **{
                        k: image[k] for k in ("member", "config", "member_architecture")
                    },
                }
        with handling():
            result = runtime.run()
        (directory / "cloud-image.tar").unlink(missing_ok=True)
        evidence = directory / "evidence"
        record["evidence"] = str(evidence)
        record["vm_gate"].update(
            exit=result.get("exit"),
            infrastructure=result.get("infrastructure"),
            error=result.get("error"),
            summary=str(directory / "summary.json"),
        )
        record["launcher_sha"] = git(launcher, "rev-parse", "HEAD").stdout.strip()
        architecture = evidence / "var/log/vm-gate/release/host-architecture"
        record["host_architecture"] = (
            architecture.read_text().split() if architecture.exists() else None
        )
        if args.project == "servers":
            for name, image in record["images"].items():
                image["guest"] = images.guest_record(directory, name)
            record["result"], record["suite_exit"] = servers.result(evidence)
            record["result_error"] = servers.infrastructure(record)
            if record["result"]:
                for name, guest in record["result"]["sources"].items():
                    if name in record["sources"]:
                        record["sources"][name].update(guest)
        else:
            record["suite_exit"] = release.suite_record(
                evidence, "aweb" if args.project == "aweb" else "cloud"
            )["exit"]
        if args.project == "aweb":
            rebuilt = evidence / "var/log/vm-gate/release/aweb/rebuilt.json"
            # The builder leaves its own markers (.gitignore) beside the files;
            # only the shipped names are compared, and a missing one is red.
            record["rebuilt_files"] = (
                {
                    name: digest
                    for name, digest in json.loads(rebuilt.read_text()).items()
                    if name in files
                }
                if rebuilt.exists()
                else None
            )
            record["ledger_rows_imported"] = result.get("ledger_rows_imported")
            if files and record["suite_exit"] == 0:
                record["installed_wheels"] = installed_wheels(evidence, args.sha)
        elif args.project in release.CLOUD_PROJECTS:
            cloud = release.CLOUD_PROJECTS[args.project]
            if cloud.native_exits:
                record["suite_classification"] = {
                    2: "refused",
                    70: "infrastructure",
                }.get(record["suite_exit"])
            if args.image and args.aweb_source and record["suite_exit"] == 0:
                record["aweb_source_built"], record["aweb_source_tag"] = cloud_inputs(
                    evidence, args.sha, cloud
                )
            # Both Cloud gates are green only when their own summary shows every
            # stage PASSED; a missing row reads MISSING and is red.
            if founder_diagnostic(args):
                record["stages"] = release.founder_stage_verdicts(evidence, args.sha)
            else:
                record["stages"] = release.cloud_stage_verdicts(
                    evidence,
                    args.sha,
                    cloud,
                    journeys=bool(record.get("journeys")),
                    pair_row=(record.get("installed_pair") or {}).get("row"),
                )
    except (Refused, Infrastructure) as exc:
        record["vm_gate"].update(
            infrastructure=exc.classification, error=str(exc), exit=int(exc.exit_code)
        )
    finally:
        # The run's image copies go on every path; the retained originals stay.
        if directory is not None:
            images.unstage(directory)
    code = exit_code(record)
    record["exit"] = code
    Path(args.receipt).write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(record, indent=2), file=out)
    return code


def release_runtime_factory():
    from .runtime import Runtime

    return Runtime


def servers_runtime(config, launcher, directory, target, run_id, spec, factory):
    """The spec's guest: the launcher's own aweb tree as the guest source, the bundles beside it."""
    aweb_repo = Path(config.get("repo") or launcher).resolve()
    source = prepare(
        aweb_repo,
        git(aweb_repo, "rev-parse", "HEAD").stdout.strip(),
        directory,
        observed=config["manifest"]["observed"],
        intent="branch",
        lock_root=config["state_root"],
    )
    config["repo"] = str(aweb_repo)
    return (factory or release_runtime_factory())(
        config=config,
        directory=directory,
        source=source,
        command=servers.command(spec["spec_sha256"], spec["root"]),
        args=target,
        run_id=run_id,
        executor_factory=partial(servers.ServersExecutor, servers=spec),
    )


def journeys_sink(args, repo):
    """The admitted head's mail sink, or None for a head without journeys.

    A head without a journeys stage keeps the four-stage contract and takes no
    --sink-repo; a head with one needs it, and its pinned commit and bytes there."""
    sink = release.cloud_journeys(repo, args.sha)
    if sink is None:
        if args.sink_repo:
            raise Refused(
                f"{args.sha}'s gate has no journeys stage: it takes no --sink-repo"
            )
        return None
    if not args.sink_repo:
        raise Refused(
            f"{args.sha}'s gate has a journeys stage: pass --sink-repo, a clone holding "
            f"{sink['file']} at {sink['commit']}"
        )
    return sink


def installed_pair(args, repo, record, platform):
    """The admitted head's installed client pair, or None.

    A head whose scripts/gate.py names an INSTALLED_PAIR_ROW needs --pair and its
    receipt pin, admitted here against the machine's platform; a head that names
    none takes no --pair. The row joins the stages the run must show PASSED."""
    row = (
        "founder"
        if founder_diagnostic(args)
        else release.installed_pair_row(repo, args.sha)
    )
    if row is None:
        if args.pair:
            raise Refused(
                f"{args.sha}'s gate names no INSTALLED_PAIR_ROW: it takes no --pair"
            )
        return None
    if not record.get("journeys"):
        raise Refused(
            f"{args.sha}'s gate names INSTALLED_PAIR_ROW without a journeys stage"
        )
    if not args.pair:
        raise Refused(
            f"{args.sha}'s gate names INSTALLED_PAIR_ROW {row}: pass --pair and --pair-receipt-sha256"
        )
    admitted = release.admit_pair(Path(args.pair), args.pair_receipt_sha256, platform)
    return {"row": row, **admitted}


def cloud_runtime(
    args,
    record,
    config,
    backend,
    machine,
    target,
    directory,
    run_id,
    key,
    launcher,
    timeout,
    factory,
):
    """Cloud's suite alone: its bundle, its image when a release, and the Hermes key."""
    aweb_repo = Path(config.get("repo") or launcher).resolve()
    source_sha = args.aweb_source or git(aweb_repo, "rev-parse", "HEAD").stdout.strip()
    if backend == "native":
        from .admission import aweb_requirements

        observed = aweb_requirements(
            git(aweb_repo, "show", source_sha + ":cli/go/go.mod").stdout,
            git(aweb_repo, "show", source_sha + ":candidate-gate/Dockerfile").stdout,
            source_sha,
        )
    else:
        observed = config["manifest"]["observed"]
    source = prepare(
        aweb_repo,
        source_sha,
        directory,
        observed=observed,
        intent="branch",
        lock_root=config["state_root"],
    )
    config["repo"] = str(aweb_repo)
    repo = Path(args.repo).resolve()
    bundle = directory / "cloud.bundle"
    gate_only = not args.image
    real_main = git(
        repo, "rev-parse", "refs/remotes/origin/main^{commit}"
    ).stdout.strip()
    bundle_sha256 = release.cloud_bundle(
        repo, args.sha, bundle, main=real_main if gate_only else None
    )
    archive = None if gate_only else directory / "cloud-image.tar"
    # Cloud's gate proves the index and its amd64 member separately: the guest
    # gets the index as its release image and runs the member resolved here.
    if gate_only:
        image = None
    elif args.image_archive:
        image = release.exported_image_archive(
            args.image, args.image_archive, args.sha, run_id, archive
        )
    else:
        image = release.image_archive(args.image, run_id, archive)
    sink = sink_path = None
    if record.get("journeys"):
        sink_path = directory / "sink.bundle"
        pinned = {
            "file": record["journeys"]["file"],
            "commit": record["journeys"]["commit"],
            "sha256": record["journeys"]["file_sha256"].removeprefix("sha256:"),
        }
        sink_sha256 = release.sink_bundle(
            Path(args.sink_repo).resolve(), pinned, sink_path
        )
        record["journeys"]["bundle_sha256"] = "sha256:" + sink_sha256
        sink = {**pinned, "bundle_sha256": sink_sha256}
    script = partial(
        release.guest_script,
        cloud_sha=args.sha,
        bundle_sha256=bundle_sha256,
        archive_sha256=image and image["archive_sha256"],
        image=args.image,
        member=image and image["member"],
        lock_source_sha=args.aweb_source,
        cloud_target="gate" if gate_only else "release-gate",
        cloud=release.CLOUD_PROJECTS[args.project],
        sink=sink,
        pair=record.get("installed_pair"),
        private=(record.get("installed_pair") or {}).get("private_directory"),
        founder_diagnostic=founder_diagnostic(args),
    )
    pair_source = None
    if record.get("installed_pair"):
        # The pair's own source commit, from the operator's aweb repository, bound to the admitted receipt.
        path = directory / "pair-source.bundle"
        digest = release.pair_source_bundle(aweb_repo, record["installed_pair"], path)
        record["installed_pair"]["source_bundle_sha256"] = "sha256:" + digest
        pair_source = {"bundle": path, "sha256": digest}
    inputs = {
        "bundle": bundle,
        "archive": archive,
        "hermes_key": key,
        "sink": sink_path,
        "pair_source": pair_source,
        "pair": record.get("installed_pair"),
        "private": (record.get("installed_pair") or {}).get("private_directory"),
    }
    if backend == "native":
        from .native import NativeRuntime

        runtime = (factory or NativeRuntime)(
            config=config,
            directory=directory,
            source=source,
            script=lambda job: script(
                remote=job,
                logs=job + "/logs",
                home=job + "/home",
                key=job + "/hermes-key",
            ),
            machine=machine,
            inputs=inputs,
            timeout=timeout,
        )
    else:
        runtime = (factory or release_runtime_factory())(
            config=config,
            directory=directory,
            source=source,
            command=script(),
            args=target,
            run_id=run_id,
            executor_factory=partial(release.ReleaseExecutor, release=inputs),
        )
    return runtime, image

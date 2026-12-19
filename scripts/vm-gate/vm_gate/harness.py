"""Dispatch one pilot diagnostic to the existing Merak guest lifecycle."""

import json
import re
from functools import partial
from pathlib import Path

from . import harness_store, release
from .errors import Refused
from .executor import REMOTE, Executor
from .source import git, prepare

ROOT = REMOTE + "/harness"
SCENARIOS = {
    "auth",
    "roster",
    "join-leave",
    "mail",
    "chat",
    "room",
    "streams",
    "polling",
    "writes",
    "storm",
    "migration",
    "restore",
    "registry",
}


def add_cli(sub):
    harness = sub.add_parser("harness", help="one pilot scale diagnostic on Merak")
    ops = harness.add_subparsers(dest="operation", required=True)
    for name in ("build", "measure"):
        cmd = ops.add_parser(name)
        cmd.add_argument("--repo", required=True)
        cmd.add_argument("--sha", required=True)
        cmd.add_argument("--guest-peak-bytes", type=int, required=True)
        if name == "build":
            cmd.add_argument("--seed", type=Path, required=True)
            for scale in harness_store.SCALES:
                cmd.add_argument(f"--{scale}-export-bytes", required=True, type=int)
        else:
            cmd.add_argument("--scale", required=True, choices=harness_store.SCALES)
            cmd.add_argument("--manifest-sha256", required=True)
            cmd.add_argument(
                "--scenario", choices=sorted(SCENARIOS), required=True, action="append"
            )


def request_for(args, settings):
    if not re.fullmatch("[0-9a-f]{40}", args.sha):
        raise Refused("harness requires a full pilot commit SHA")
    reserve = settings.get("harness_cleanup_reserve_bytes")
    if type(reserve) is not int or reserve <= 0 or args.guest_peak_bytes <= 0:
        raise Refused(
            "positive guest peak and operator harness_cleanup_reserve_bytes required"
        )
    windows = settings.get("harness_slot_seconds")
    window = windows.get(args.operation) if isinstance(windows, dict) else None
    if type(window) is not int or not 0 < window <= 86400:
        raise Refused("operator must set the measured slot window for this operation")
    request = {
        "slot_seconds": window,
        "operation": args.operation,
        "sha": args.sha,
        "guest_peak_bytes": args.guest_peak_bytes,
        "reserve_bytes": reserve,
    }
    if args.operation == "build":
        try:
            if args.seed.stat().st_size > harness_store.HEADER:
                raise ValueError("seed too large")
            seed = json.loads(args.seed.read_bytes())
            harness_store.check_seed(seed)
        except (ValueError, OSError) as exc:
            raise Refused(f"invalid seed specification: {exc}") from None
        limits = {"full": args.full_export_bytes, "small": args.small_export_bytes}
        if min(limits.values()) <= 0 or sum(limits.values()) > harness_store.CAP:
            raise Refused(
                "positive full and small export limits must total at most 150 GB"
            )
        request.update(seed=seed, export_bytes=limits)
    else:
        if len(args.scenario) != 1 or not re.fullmatch(
            "[0-9a-f]{64}", args.manifest_sha256
        ):
            raise Refused("measure takes one scenario and a manifest SHA-256")
        request.update(
            scenario=args.scenario[0],
            scale=args.scale,
            manifest_sha256=args.manifest_sha256,
        )
    return request


class HarnessExecutor(Executor):
    def __init__(self, *args, request, pilot_bundle, bundle_digest):
        super().__init__(*args)
        self.request = request
        self.pilot_bundle = pilot_bundle
        self.bundle_digest = bundle_digest

    def prepare(self, server, timeout):
        super().prepare(server, timeout)
        self.run(
            f"install -d -m 0755 {ROOT} && install -d -o gateuser -g gateuser -m 0700 {ROOT}/output",
            "harness-directories",
        )
        self.upload(self.pilot_bundle, ROOT + "/pilot.bundle", mode="0444")
        for name, data in [
            ("request", self.request),
            ("seed", self.request.get("seed", {})),
        ]:
            path = self.directory / (name + ".json")
            path.write_bytes(harness_store.encoded(data))
            self.upload(path, ROOT + "/" + path.name, mode="0444")
        sha = self.request["sha"]
        self.run(
            f"set -eu; cd {ROOT}; echo '{self.bundle_digest}  pilot.bundle' | sha256sum -c -; "
            f"install -d -o gateuser -g gateuser pilot; "
            f"runuser -u gateuser -- git clone -q pilot.bundle pilot; "
            f"runuser -u gateuser -- git -C pilot checkout -q --detach {sha}; "
            f'test "$(runuser -u gateuser -- git -C pilot rev-parse HEAD)" = {sha}',
            "harness-checkout",
        )
        # Keep limits scoped to the diagnostic's own guest. Check available
        # space before staging the compressed input, which is in the estimate.
        self.run(
            self.env(root=True) + "python3 -m vm_gate.harness_guest prepare",
            "harness-preflight",
        )


def runtime(config, args, directory, run_id, factory):
    from .config import select_manifest
    from .runtime import Runtime

    if release.check_machine("merak", config) != ("linux/amd64", "merak"):
        raise Refused("pilot diagnostics require the linux/amd64 Merak guest")
    select_manifest(config, "merak")
    request = request_for(args, config["merak"])
    # This is a non-release branch diagnostic; old pinned heads are valid.
    pilot = Path(args.repo).resolve()
    approved = config["merak"].get("harness_pilot_repo")
    if not approved or pilot != Path(approved).resolve():
        raise Refused("harness repo must be the operator's pilot checkout")
    if (
        git(
            pilot, "rev-parse", "--verify", args.sha + "^{commit}", check=False
        ).stdout.strip()
        != args.sha
    ):
        raise Refused("pilot commit missing")
    bundle = directory / "pilot.bundle"
    digest = release.cloud_bundle(pilot, args.sha, bundle)
    repo = Path(config["repo"]).resolve()
    source = prepare(
        repo,
        git(repo, "rev-parse", "HEAD").stdout.strip(),
        directory,
        observed=config["manifest"]["observed"],
        intent="branch",
        lock_root=config["state_root"],
    )
    args.target, args.type, args.stages = "merak", None, None
    args.timeout = config["merak"].get("release_timeout_seconds")
    if type(args.timeout) is not int or not 0 < args.timeout <= 14400:
        raise Refused(
            "harness requires a positive Merak execution budget up to 14400 seconds"
        )
    config["harness"] = request
    return (factory or Runtime)(
        config=config,
        args=args,
        directory=directory,
        source=source,
        run_id=run_id,
        command="python3 -m vm_gate.harness_guest",
        executor_factory=partial(
            HarnessExecutor, request=request, pilot_bundle=bundle, bundle_digest=digest
        ),
    )

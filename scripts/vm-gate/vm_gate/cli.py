"""CLI admission completes locally before constructing a provider client."""

import argparse
import json
import os
from functools import partial
from pathlib import Path
import sys
import time
import uuid

from . import aweb, harness, release
from .admission import aweb_requirements
from .config import load, select_manifest, select_target
from .errors import Infrastructure, Refused
from .lifecycle import write_summary
from .source import git, prepare
from .signals import handling


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Refused(message)


def parser():
    p = Parser(prog="vm-gate")
    p.add_argument("--config", default=os.environ.get("VM_GATE_CONFIG"))
    sub = p.add_subparsers(dest="action", required=True)
    run = sub.add_parser("run")
    run.add_argument("--repo", required=True)
    run.add_argument("--sha", required=True)
    work = run.add_mutually_exclusive_group()
    work.add_argument("--stages")
    work.add_argument("--command")
    run.add_argument("--intent", choices=["branch", "train"], default="branch")
    run.add_argument("--type", choices=["ccx33", "ccx43"])
    run.add_argument("--target", choices=["merak", "hetzner"])
    run.add_argument("--merak-slot", type=int, help="slot number from merak.slots")
    run.add_argument(
        "--merak-memory-class", help="workload class from merak.memory_classes"
    )
    run.add_argument("--timeout", type=int, default=7200)
    # A project receipt: one project's full gate for its release command.
    run.add_argument("--project", choices=["aweb", "ac", "aweb-cloud", "servers"])
    run.add_argument("--diagnostic", choices=["hosted-founder"])
    run.add_argument("--machine")
    run.add_argument("--receipt")
    run.add_argument("--files")
    run.add_argument("--image")
    # The release image's own OCI export: its index and amd64 member are read from this file, no registry.
    run.add_argument("--image-archive")
    run.add_argument("--aweb-source")
    run.add_argument("--steps")
    # aweb-cloud's journeys stage: a clone holding the mail sink its gate pins.
    run.add_argument("--sink-repo")
    # aweb-cloud's installed client pair: its directory and its receipt's pinned sha256.
    run.add_argument("--pair")
    run.add_argument("--pair-receipt-sha256")
    # One case of the installed-journeys lane alone, while its journey step is worked on.
    run.add_argument("--installed-case")
    harness.add_cli(sub)
    snap = sub.add_parser("snapshot")
    snap.add_argument("--sha", required=True)
    snap.add_argument("--repo")
    sub.add_parser("reap")
    sub.add_parser("status")
    return p


def default_factory(*args, **kwargs):
    from .runtime import Runtime

    return Runtime(*args, **kwargs)


def main(argv=None, *, factory=None, out=None):
    os.umask(0o077)
    out = out or sys.stdout
    directory = None
    sha = None
    pair = None
    try:
        args = parser().parse_args(argv)
        if args.action == "run" and args.merak_slot is not None:
            if args.merak_slot < 1:
                raise Refused("--merak-slot must be positive")
            if args.project or args.receipt:
                raise Refused(
                    "--merak-slot selects a bounded branch run, not a project gate"
                )
            if args.intent == "train" or not (args.command or args.stages):
                raise Refused("the full candidate gate requires the whole host")
            if {aweb.INSTALLED, "integration"}.intersection(
                (args.stages or "").split()
            ):
                raise Refused("candidate journey stages require the whole host")
        if (
            args.action == "run"
            and args.merak_memory_class is not None
            and (args.project or args.receipt)
        ):
            raise Refused(
                "--merak-memory-class selects the class of a Merak branch run"
            )
        if args.action == "run" and args.project and args.installed_case is not None:
            raise Refused("--installed-case is not for --project")
        if args.action == "run" and (args.project or args.receipt):
            if not (args.project and args.receipt):
                raise Refused("--project and --receipt go together")
            from .project import project_job

            return project_job(args, factory=factory, out=out)
        if args.action == "run" and (
            args.diagnostic
            or args.machine
            or args.files
            or args.image
            or args.image_archive is not None
            or args.aweb_source
            or args.steps
            or args.sink_repo
        ):
            raise Refused(
                "--diagnostic, --machine, --files, --image, --image-archive, "
                "--aweb-source, --steps and --sink-repo need --project"
            )
        if (
            args.action == "run"
            and args.installed_case is not None
            and args.stages != aweb.INSTALLED
        ):
            raise Refused(f"--installed-case needs --stages {aweb.INSTALLED}")
        if args.action == "run" and bool(args.pair) != bool(args.pair_receipt_sha256):
            raise Refused("--pair and --pair-receipt-sha256 go together")
        if not args.config:
            raise Refused("external --config or VM_GATE_CONFIG is required")
        if os.geteuid() == 0:
            raise Refused("UID 0 refused at operator admission")
        repo = Path(
            getattr(args, "repo", None) or Path(__file__).resolve().parents[3]
        ).resolve()
        config = load(args.config, repo)
        if getattr(args, "repo", None) is None and config.get("repo"):
            repo = Path(config["repo"]).resolve()
            config = load(args.config, repo)
        if args.action == "harness":
            launcher = Path(__file__).resolve().parents[3]
            tooling = Path(config.get("repo") or launcher).resolve()
            config = load(args.config, tooling)
            config["repo"] = str(tooling)
            sha = args.sha
            run_id = "vm-" + uuid.uuid4().hex
            directory = Path(config["state_root"]) / "runs" / run_id
            directory.mkdir(parents=True, mode=0o700)
            config["ledger"] = str(directory / "diagnostic-ledger" / "ledger.tsv")
            runtime = harness.runtime(config, args, directory, run_id, factory)
            with handling():
                result = runtime.run()
            print(json.dumps(result, indent=2), file=out)
            return result["exit"]
        if args.action in {"run", "snapshot"}:
            sha = args.sha
            run_id = "vm-" + uuid.uuid4().hex
            directory = Path(config["state_root"]) / "runs" / run_id
            directory.mkdir(parents=True, mode=0o700)
            if args.action == "run":
                select_target(args, config)
                if args.merak_slot and args.target != "merak":
                    raise Refused("--merak-slot requires the Merak target")
                if args.merak_memory_class is not None and args.target != "merak":
                    raise Refused("--merak-memory-class requires the Merak target")
                select_manifest(config, args.target)
                if args.timeout <= 0:
                    raise Refused("timeout must be positive")

                # The head's own complete stage list, read from its Git objects before anything is allocated.
                def read(path):
                    return git(repo, "show", f"{sha}:{path}").stdout

                head = aweb.head_stages(read)
                invocation = aweb.command(
                    stages=args.stages,
                    focused=args.command,
                    intent=args.intent,
                    head=head,
                    named=aweb.named_stages(read, head),
                )
                if (
                    aweb.INSTALLED in aweb.selected(args.stages, args.command, head)
                    and not args.pair
                ):
                    raise Refused(
                        f"{sha} runs {aweb.INSTALLED}: pass its admitted --pair and --pair-receipt-sha256"
                    )
                if args.installed_case is not None:
                    invocation = aweb.one_case(
                        invocation,
                        args.installed_case,
                        read,
                    )
                if args.pair:
                    # The installed-journeys lane's pair: admitted here, before any machine, against the guest's
                    # declared platform; placed read-only and rechecked in the guest before the gate.
                    if args.target != "merak" or args.command:
                        raise Refused(
                            "--pair goes to the candidate gate's stages on the merak target"
                        )
                    platform, _ = release.check_machine("merak", config)
                    pair = release.admit_pair(
                        Path(args.pair), args.pair_receipt_sha256, platform
                    )
                    invocation = release.pair_candidate_command(pair, invocation)
                observed = config["manifest"]["observed"]
                intent = args.intent
            else:
                invocation = None
                intent = "branch"
                observed = aweb_requirements(
                    git(repo, "show", sha + ":cli/go/go.mod").stdout,
                    git(repo, "show", sha + ":candidate-gate/Dockerfile").stdout,
                    sha,
                )
            source = prepare(
                repo,
                sha,
                directory,
                observed=observed,
                intent=intent,
                lock_root=config["state_root"],
            )
            config["repo"] = str(repo)
        else:
            run_id = None
            source = None
            invocation = None
        extra = {}
        if pair is not None:
            extra["executor_factory"] = partial(release.PairExecutor, pair=pair)
        runtime = (factory or default_factory)(
            config=config,
            directory=directory,
            source=source,
            command=invocation,
            args=args,
            run_id=run_id,
            **extra,
        )
        with handling():
            result = getattr(runtime, args.action)()
        if pair is not None:
            result["installed_pair"] = release.pair_record(pair)
        if getattr(args, "installed_case", None) is not None:
            result["installed_case"] = args.installed_case
        if directory is not None:
            write_summary(directory, result)
        if result.get("spend", {}).get("warn"):
            print(
                "vm-gate: WARNING: daily spend and outstanding reservations reached EUR 20",
                file=sys.stderr,
            )
        print(json.dumps(result, indent=2), file=out)
        return int(result.get("exit", 0))
    except BaseException as exc:
        if isinstance(exc, SystemExit):
            raise
        known = isinstance(exc, (Refused, Infrastructure))
        result = {
            "sha": sha,
            "exit": int(exc.exit_code) if known else 70,
            "infrastructure": exc.classification if known else "infrastructure",
            "error": str(exc) if known else type(exc).__name__,
            "finished": time.time(),
        }
        if directory is not None:
            write_summary(directory, result)
        print(json.dumps(result, indent=2), file=out)
        return result["exit"]


if __name__ == "__main__":
    raise SystemExit(main())

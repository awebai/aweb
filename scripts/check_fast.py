#!/usr/bin/env python3
"""The fast check: a developer tests only what a change touches, in one to two minutes (`make check-fast`).

It takes the change of this branch, committed or not, since its merge base with the line, maps each changed path to a
part of the repository, and runs that part's build and type checks and the tests that bear on the change. It needs no
PostgreSQL, no Redis, no Docker and no hosted service: a test that needs one is left to the full run, and the last line
counts it, as left or as skipped. A path that the map cannot follow is never passed over: the last line then says that the change needs the full
gate, and the exit code is 6.

    python3 scripts/check_fast.py [--slow] [<base ref>]

Exit codes: 0 green; 1 red; 2 no merge base with the base ref; 5 not started, the machine is too busy; 6 green, but the
change needs the full gate.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
LINE = "origin/agents/elderwand-aweb-defaults-stream"

GREEN, RED, NO_BASE, TOO_BUSY, NEEDS_THE_FULL_GATE = 0, 1, 2, 5, 6

# The native client's Go code. What lies beside it in cli/go is the frozen aw, which this line does not change.
CLIENT = "cli/go/aweb"
MODULE = "github.com/awebai/aw/"
# These two hold most of the client's test time, so their tests run in several processes at once.
SPLIT = ("aweb/cmd/aweb", "aweb/internal/wake")
# Packages whose tests read or build more than the package imports: two scan the whole client, and wake's build the
# program and run its `wake` commands.
READS = {
    "aweb/internal/registrysel": CLIENT,
    "aweb/internal/testhome": CLIENT,
    "aweb/internal/wake": f"{CLIENT}/cmd/aweb/wake",
}
# The client's program is built for these too, and no workflow builds it for them.
OTHER_SYSTEMS = ("windows", "darwin")
# Tests that take from 24 s to 137 s each, most of it waiting. Each runs only when the change touches one of the paths that
# it names, or with --slow; else it is left to the full run, by number.
SLOW = {
    "TestTheEverydayVerbsReachTheFramework": ("cmd/aweb/spawn", "cmd/aweb/framework"),
    "TestAwebJSONBeforeSpawnIsTheFrameworksToo": (
        "cmd/aweb/spawn",
        "cmd/aweb/framework",
    ),
    "TestRefusedMessageReturnsFromFreshSnapshot": ("internal/wake/refused_snapshot",),
    "TestPersistentRefusalBacksOffAndResumeRecovers": (
        "internal/wake/refusal_backoff",
    ),
    "TestBrokerCursorPersistentRefusalBacksOff": ("internal/wake/cursor",),
}
# The native client's real stack starts the server and awid on PostgreSQL. Such a test fails with this text when there is
# no PostgreSQL (stack_test.go, stack_unix_test.go), and the fast check gives it none.
NEEDS_POSTGRESQL = "PGHOST must name the host PostgreSQL"
REAL_STACK = "TestRealStack"
# What scripts/test-egress/native.py prints when a test called a public host, or when it failed itself.
GUARD_REFUSED = ("TEST EGRESS DENIED", "TEST EGRESS GUARD ERROR")

# The Node packages with tests. The other four build channel-core in, and their builds write channel-core's dist, so
# they run one after the other.
CORE = "channel-core"
BUILD_CORE_IN = ("channel", "channel-standing", "pi-extension", "pi-standing")
# The channel plugin that the framework carries: a build of packages/channel-standing, with channel-core in it.
PLUGIN = "framework/oats-package/capabilities/aweb-messaging/plugin"
# The desktop and the other packages in the framework, its images, what many of its tests share, and that build.
FRAMEWORK_NOT_FOLLOWED = (
    "framework/packages",
    "framework/container",
    "framework/tests",
    "framework/test/helpers",
    "framework/test/fixtures",
    "framework/test/golden",
    PLUGIN,
)
# Each Python part, with the parts whose code imports it.
PYTHON_PARTS = {
    "server": (),
    "awid": ("server", "key-holder", "mailbox-verifier"),
    "key-holder": (),
    "mailbox-verifier": (),
}
IN_A_PACKAGE = re.compile(
    rf"packages/({'|'.join((CORE, *BUILD_CORE_IN))})/(?:src|test|scripts)/.+"
)
# Its tests need no database and no service, and take 2 s. The other parts have no mark for such a test.
RUNS_WITH_NO_SERVICE = "mailbox-verifier"

# A framework file with no test of its own name is followed when at most this many test files name it: they all run.
# framework/AGENTS.md lets a developer run one or two test files here, and leaves the rest to GitHub.
FEW = 2
# It names many files as examples of a change, and runs none of them.
ONLY_LISTS_FILES = "framework/test/continuous-integration.test.mjs"

# Programs with the name of a test file and no unit test in them: `unittest` finds none there, and calls that red.
NO_UNIT_TESTS = (
    "scripts/test_federation_authority_mutations.py",
    "scripts/test_server_local.py",
)

# The tests that no check of a pull request on GitHub runs, by their files, with the target that does.
# The first line that fits a path counts.
NOT_ON_GITHUB = {
    r"key-holder/.*": "make test-key-holder",
    r"mailbox-verifier/.*": "make test-mailbox-verifier",
    r"packages/channel/.*": "make test-channel",
    r"packages/channel-standing/.*": "make test-channel-standing",
    rf"{PLUGIN}/.*": "make test-channel-standing",
    r"packages/pi-extension/.*": "make test-pi-extension",
    r"packages/pi-standing/.*": "make test-pi-standing",
    r"packages/hermes-aweb-platform/.*": "make test-hermes-platform",
    r"packages/hermes-aweb-platform-standing/.*": "make test-hermes-platform-standing",
    r"scripts/test_federation_authority_mutations\.py": "make test-federation-authority-mutations",
    r"scripts/.*\.py": "make test-scripts",
}
# What a change can break and the fast check does not run.
OF_THE_FRAMEWORK = "the framework's other tests"
START_THE_CLIENT = (
    "the server's tests that run the client, the framework or channel-core"
)
READ_THE_DOCUMENTS = (
    "the tests of the server and awid that read the documents and vectors"
)
START_THE_STACK = "the client's tests that start the server, awid or the key holder"

# Where a changed .md is a document: the other trees hold copies and skills that their own checks compare.
DOCUMENTS = ("docs", "changelog", "knowledge")

# A change to these changes what every test of their part runs on.
MANIFESTS = {
    "package.json",
    "package-lock.json",
    "pyproject.toml",
    "uv.lock",
    "go.mod",
    "go.sum",
}


@dataclass
class Plan:
    """What a change selects."""

    go: list[str] = field(default_factory=list)  # changed paths of the client
    packages: set[str] = field(default_factory=set)
    framework: bool = False
    framework_tests: set[str] = field(default_factory=set)
    python: dict[str, list[str]] = field(default_factory=dict)
    scripts: set[str] = field(default_factory=set)
    documents: bool = False
    # Files that a test of the client can read by name.
    named: set[str] = field(default_factory=set)
    left: set[str] = field(default_factory=set)
    unfollowed: list[str] = field(default_factory=list)
    with_slow: bool = False
    tested: list[str] = field(default_factory=list)  # the client's packages that ran


def under(path: str, *trees: str) -> bool:
    return any(path == tree or path.startswith(tree + "/") for tree in trees)


def workers_at(load: float) -> int:
    """How many things run at once on a machine with this load. 0: do not start."""
    return 4 if load <= 8 else 2 if load <= 24 else 0


def exit_of(green: bool, unfollowed: list[str]) -> int:
    return RED if not green else NEEDS_THE_FULL_GATE if unfollowed else GREEN


def on_github(path: str) -> str:
    """What to add to the name of a file's tests when no check on GitHub runs them."""
    for files, target in NOT_ON_GITHUB.items():
        if re.fullmatch(files, path):
            return f" (`{target}`; no check on GitHub runs it)"
    return ""


def framework_tests_of(path: str, exists) -> set[str]:
    """The framework test files that carry the name of a changed file, of its capability, or of both.

    `lib/organisation.mjs` has `organisation.test.mjs`; `capabilities/aweb-messaging/lib/stream-bridge.mjs` has
    `aweb-messaging-stream-bridge.test.mjs`; `capabilities/aweb-memory/lib/memory.mjs` has `aweb-memory.test.mjs`.
    """
    if path.startswith("framework/test/") and path.endswith(".test.mjs"):
        return {path} if exists(path) else set()
    stem = PurePosixPath(path).name.split(".")[0]
    names = {stem}
    if capability := re.search(r"/capabilities/([^/]+)/", path):
        names |= {capability[1], f"{capability[1]}-{stem}"}
    return {test for name in names if exists(test := f"framework/test/{name}.test.mjs")}


def test_of_a_script(name: str) -> str:
    """`check_fast.py` has `test_check_fast.py`, and `fork-daily-merge` has `test_fork_daily_merge.py`."""
    stem = name.removeprefix("test_").removesuffix(".py").replace("-", "_")
    return f"scripts/test_{stem}.py"


def follow_in_the_framework(plan: Plan, path: str, exists, tests_naming) -> None:
    """A file of the framework is followed when a test has its name, or when few tests name it."""
    plan.framework = True
    plan.left |= {OF_THE_FRAMEWORK, START_THE_CLIENT}
    if path.endswith(".md") and (under(path, "framework/docs") or path.count("/") == 1):
        # validate reads each document. A test with a document's name is about the code.
        plan.documents = True
        return
    if not exists(path):
        plan.unfollowed.append(path)
        return
    plan.named.add(path)
    if own := framework_tests_of(path, exists):
        plan.framework_tests |= own
    elif 0 < len(naming := tests_naming(path)) <= FEW:
        plan.framework_tests |= naming
    else:
        plan.unfollowed.append(path)


def plan_of(changed: list[str], exists, tests_naming) -> Plan:
    """The map from a changed path to what the fast check runs for it.

    `tests_naming` gives the framework's test files that name a file of the framework.
    """
    plan = Plan()
    for path in changed:
        name = PurePosixPath(path).name
        part = path.split("/")[0]
        if under(path, CLIENT):
            plan.go.append(path)
            plan.left.add(START_THE_CLIENT)
        elif name in MANIFESTS or under(path, *FRAMEWORK_NOT_FOLLOWED):
            plan.unfollowed.append(path)
        elif part == "framework":
            follow_in_the_framework(plan, path, exists, tests_naming)
        elif path.endswith(".md") and (part in DOCUMENTS or path == name):
            plan.documents = True
            if part == "docs":
                plan.left.add(READ_THE_DOCUMENTS)
        elif not exists(path):
            plan.unfollowed.append(path)
        elif under(path, "docs", "test-vectors"):
            plan.documents = True
            plan.named.add(path)
            plan.packages.add(CORE)  # its tests read the vectors too
            plan.left.add(READ_THE_DOCUMENTS)
        elif in_package := IN_A_PACKAGE.fullmatch(path):
            package = in_package[1]
            plan.packages |= {CORE, *BUILD_CORE_IN} if package == CORE else {package}
            plan.left.add(START_THE_CLIENT)
            if package in (CORE, "channel-standing"):
                plan.left.add(
                    f"whether {PLUGIN} is this build{on_github(PLUGIN + '/')}"
                )
        elif part in PYTHON_PARTS and path.endswith(".py"):
            plan.python.setdefault(part, []).append(path)
            plan.left.add(START_THE_STACK)
            for each in (part, *PYTHON_PARTS[part]):
                plan.python.setdefault(each, [])
                if each != RUNS_WITH_NO_SERVICE:
                    plan.left.add(f"the tests of {each}{on_github(each + '/')}")
        elif (
            re.fullmatch(r"scripts/(\w+\.py|[\w-]+)", path)
            and exists(test := test_of_a_script(name))
            and test not in NO_UNIT_TESTS
        ):
            plan.scripts.add(test)
            plan.left.add(f"the other tests of scripts{on_github(path)}")
        else:
            plan.unfollowed.append(path)
    return plan


def left_as_slow(tests: list[str], changed: list[str]) -> set[str]:
    """Which of these tests are slow, and not of what changed."""
    return {
        test
        for test in tests
        for name, paths in SLOW.items()
        if test.startswith(name)
        and not any(c.startswith(f"{CLIENT}/{p}") for c in changed for p in paths)
    }


def package_of(path: str, folders: set[str]) -> str | None:
    """The Go package that a file is in: the nearest folder upward that is one, so testdata and embedded files count."""
    return next(
        (str(p) for p in PurePosixPath(path).parents if str(p) in folders), None
    )


def go_packages_of(
    changed: list[str], reads_a_named_file: set[str], listed: list[dict]
) -> list[str]:
    """The Go packages whose tests bear on the change: each changed package, and each package that imports one.

    `listed` is `go_list`'s answer. Nothing imports a test, so a package of which only tests changed brings no other
    package with it.
    """
    by_folder = {p["Dir"]: p["ImportPath"] for p in listed}
    chosen = {
        p["ImportPath"]
        for p in listed
        if (tree := READS.get(p["ImportPath"].removeprefix(MODULE)))
        and any(path.startswith(tree) for path in changed)
    }
    for path in reads_a_named_file:
        if package := package_of(path, set(by_folder)):
            chosen.add(by_folder[package])
    code = set()
    for path in changed:
        if package := package_of(path, set(by_folder)):
            chosen.add(by_folder[package])
            if not path.endswith("_test.go"):
                code.add(by_folder[package])
    deps = {p["ImportPath"]: {p["ImportPath"], *p.get("Deps", [])} for p in listed}
    for p in listed:
        used = set(deps[p["ImportPath"]])
        for imported in p.get("TestImports", []):
            used |= deps.get(imported, set())
        if used & code:
            chosen.add(p["ImportPath"])
    return sorted(chosen)


@dataclass
class GoResult:
    red: dict[str, str]  # a test, and what it printed
    left: int  # tests that need PostgreSQL
    passed: int
    skipped: int


def read_go_events(asked: list[str], events: list[dict]) -> GoResult:
    """Reads one test process. A failed test is red, unless it says that it needs PostgreSQL.

    Only the innermost failed subtest speaks for its parents. A test that was asked for and never ended is red too: the
    process died before it.
    """
    output: dict[str, list[str]] = {}
    ended: dict[str, str] = {}
    for event in events:
        if test := event.get("Test"):
            if event["Action"] == "output":
                output.setdefault(test, []).append(event["Output"])
            elif event["Action"] in ("pass", "fail", "skip"):
                ended[test] = event["Action"]
    failed = [t for t, how in ended.items() if how == "fail"]
    innermost = [
        t for t in failed if not any(other.startswith(t + "/") for other in failed)
    ]
    text = {t: "".join(output.get(t, [])) for t in innermost}
    red = {t: said for t, said in text.items() if NEEDS_POSTGRESQL not in said}
    red |= {
        t: "it did not end\n" + "".join(output.get(t, []))
        for t in asked
        if t not in ended
    }
    whole = Counter(how for t, how in ended.items() if "/" not in t)
    left = {t.split("/")[0] for t in innermost if t not in red}
    return GoResult(red, len(left), whole["pass"], whole["skip"])


# From here on: the running.


@dataclass
class Result:
    ok: bool
    said: str = ""  # shown when it is red
    tests: Counter = field(
        default_factory=Counter
    )  # the client's: passed, skipped, left
    more: list = field(default_factory=list)  # jobs that this one made ready


def call(command: list, cwd: Path = ROOT, env=None, as_one=False, **more):
    """Runs a command and keeps what it printed. `as_one`: its errors stand between its output, for a reader.
    Else they are apart: git and go print warnings and downloads there, beside a list that this program reads."""
    errors = subprocess.STDOUT if as_one else subprocess.PIPE
    return subprocess.run(
        command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=errors, **more
    )


def changed_since(base: str, cwd: Path = ROOT) -> list[str] | None:
    """Every path that differs from the merge base with `base`: committed, not committed, new and deleted."""
    found = call(["git", "merge-base", "HEAD", base], cwd, text=True)
    if found.returncode != 0:
        return None
    changed = set()
    for listing in (
        ["diff", "--name-only", "--no-renames", "-z", found.stdout.strip()],
        ["ls-files", "--others", "--exclude-standard", "-z"],
    ):
        changed |= set(
            call(["git", *listing], cwd, text=True, check=True).stdout.split("\0")
        )
    return sorted(changed - {""})


def environment() -> dict[str, str]:
    """This environment with the Go that go.mod names, no database, and nothing of an agent that runs this: a test must
    not reach the agent's own identity, home or terminal."""
    services = {"PGHOST", "DATABASE_URL", "REDIS_URL"}
    of_an_agent = ("OATS_", "AWEB_", "TMUX")
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in services and not k.startswith(of_an_agent)
    }
    module = ROOT / "cli/go"
    if (
        shutil.which("mise")
        and call(["sh", "-c", "go version"], module, env).returncode
    ):
        # Where mise holds several versions and names none for this folder, its `go` only fails.
        version = re.search(r"^go (\S+)", (module / "go.mod").read_text(), re.M)[1]
        where = call(["mise", "where", f"go@{version}"], text=True)
        if where.returncode == 0:
            env["PATH"] = f"{where.stdout.strip()}/bin:{env['PATH']}"
    return env


def run(commands: list[list[str]], cwd: str, env: dict[str, str]) -> Result:
    """Runs the commands one after the other, and stops at the first that fails."""
    for command in commands:
        done = call(command, ROOT / cwd, env, as_one=True, text=True)
        if done.returncode != 0:
            return Result(False, f"$ {' '.join(command)}\n{done.stdout}")
    return Result(True)


def command(cwd: str, env: dict[str, str], *commands: list[str]):
    return lambda: run(list(commands), cwd, env)


def files_naming(names: list[str], where: str) -> set[str]:
    """The files of a folder that hold one of these names, or a path that ends with it, in quotes."""
    if not names:
        return set()
    either = "|".join(re.escape(name) for name in names)
    grep = [
        "git",
        "grep",
        "--untracked",
        "-lE",
        f"[\"'`/]({either})[\"'`]",
        "--",
        where,
    ]
    return set(call(grep, text=True).stdout.split())


def tests_that_name(paths: set[str]) -> set[str]:
    """The client's test files that name one of these files."""
    names = [PurePosixPath(path).name for path in paths]
    return files_naming(names, f"{CLIENT}/**_test.go")


def shortest_name(path: str, files: list[str]) -> str:
    """The end of a path that no other of these files has: `memory.mjs`, or `aweb-memory/lib/command.mjs`."""
    parts = PurePosixPath(path).parts
    ends = ("/".join(parts[-n:]) for n in range(1, len(parts)))
    others = [f"/{file}" for file in files if file != path]
    return next(
        (end for end in ends if not any(o.endswith(f"/{end}") for o in others)), path
    )


def framework_tests_naming(path: str) -> set[str]:
    """The framework's test files that import, start or read this file, as far as its name in them says so."""
    listing = ["git", "ls-files", "--cached", "--others", "--exclude-standard"]
    files = call([*listing, "framework"], text=True).stdout.splitlines()
    tests = files_naming(
        [shortest_name(path, files)], ":(glob)framework/test/*.test.mjs"
    )
    return tests - {ONLY_LISTS_FILES}


def go_test(binary: Path, folder: str, tests: list[str], env: dict[str, str]):
    """One process that runs these tests of a package. No test in it can call a public host."""

    def job() -> Result:
        asked = [t for t in tests if not t.startswith(REAL_STACK)]
        if not asked:
            return Result(True, tests=Counter(left=len(tests)))
        guard = [sys.executable, ROOT / "scripts/test-egress/native.py", "--"]
        flags = ["-test.v=test2json", "-test.timeout=5m", "-test.paniconexit0"]
        only = ["-test.run", f"^({'|'.join(asked)})$"]
        ran = call([*guard, binary, *flags, *only], ROOT / folder, env, as_one=True)
        # After the run, not around it: a test that test2json starts itself ignores an interrupt.
        read = call(
            ["go", "tool", "test2json"],
            ROOT / "cli/go",
            env,
            input=ran.stdout,
            check=True,
        )
        events = [json.loads(line) for line in read.stdout.splitlines()]
        result = read_go_events(asked, events)
        rest = "".join(
            e["Output"] for e in events if e["Action"] == "output" and "Test" not in e
        )
        said = "".join(f"{test}\n{text}\n" for test, text in result.red.items()) + rest
        # The process fails for a test that needs PostgreSQL too, so its exit code alone says nothing then.
        failed = (
            ran.returncode != 0
            and not result.left
            or any(w in rest for w in GUARD_REFUSED)
        )
        count = Counter(passed=result.passed, skipped=result.skipped)
        count["left"] = result.left + len(tests) - len(asked)
        return Result(not result.red and not failed, said, count)

    return job


def go_list(env: dict[str, str]) -> list[dict]:
    """The packages of the client, each `Dir` relative to the repository."""
    row = '{{.ImportPath}}\t{{.Dir}}\t{{join .Deps " "}}\t{{join .TestImports " "}} {{join .XTestImports " "}}\t{{len .TestGoFiles}}{{len .XTestGoFiles}}'
    listed = call(
        ["go", "list", "-f", row, "./aweb/..."], ROOT / "cli/go", env, text=True
    )
    if listed.returncode != 0:
        raise Unreadable(listed.stderr)
    packages = []
    for line in listed.stdout.splitlines():
        name, folder, deps, imports, tests = line.split("\t")
        packages.append(
            {
                "ImportPath": name,
                "Dir": str(Path(folder).relative_to(ROOT)),
                "Deps": deps.split(),
                "TestImports": imports.split(),
                "Tested": tests != "00",
            }
        )
    return packages


class Unreadable(Exception):
    """What `go list` or a test program said in place of its list."""


def test_programs(packages: list[str], scratch: Path) -> dict[str, Path]:
    """Where each package's test program is built. Go names it by the last part of the package's path, and refuses two
    of one name in one folder."""
    programs: dict[str, Path] = {}
    for package in packages:
        name = f"{PurePosixPath(package).name}.test"
        same = sum(1 for program in programs.values() if program.name == name)
        programs[package] = scratch / str(same) / name
    return programs


def go_checks(
    plan: Plan, workers: int, env: dict[str, str], programs: dict[str, Path]
) -> Result:
    """The format of what changed, the vet and the other systems' builds of the whole client, and the test programs."""
    go = [
        f"{ROOT}/{path}"
        for path in plan.go
        if path.endswith(".go") and (ROOT / path).exists()
    ]
    if go:
        format = call(["gofmt", "-l", *go], env=env, text=True)
        if format.returncode or format.stdout:
            return Result(
                False,
                f"gofmt -l names what is not formatted:\n{format.stdout}{format.stderr}",
            )
    parallel = ["-p", str(workers)]
    checks = [["go", "vet", *parallel, "./aweb/..."]]
    for system in OTHER_SYSTEMS:
        checks.append(["env", f"GOOS={system}", "go", "build", *parallel, "./aweb/..."])
    for folder in sorted({program.parent for program in programs.values()}):
        packages = [
            package for package, program in programs.items() if program.parent == folder
        ]
        checks.append(["go", "test", "-c", *parallel, "-o", f"{folder}/", *packages])
    return run(checks, "cli/go", env)


def go_job(plan: Plan, workers: int, env: dict[str, str], scratch: Path):
    """Checks and builds the client, and gives back the runs of the chosen packages' tests."""

    def job() -> Result:
        try:
            listed = go_list(env)
            chosen = go_packages_of(plan.go, tests_that_name(plan.named), listed)
            tested = [p for p in listed if p["ImportPath"] in chosen and p["Tested"]]
            programs = test_programs([p["ImportPath"] for p in tested], scratch)
            result = go_checks(plan, workers, env, programs)
            slow_left = 0
            for package in tested if result.ok else []:
                name = package["ImportPath"].removeprefix(MODULE)
                plan.tested.append(name)
                binary = programs[package["ImportPath"]]
                names = call(
                    [binary, "-test.list", "."], ROOT / package["Dir"], env, text=True
                )
                if names.returncode != 0:
                    raise Unreadable(names.stdout + names.stderr)
                tests = re.findall(r"^(?:Test|Example|Fuzz)\w*$", names.stdout, re.M)
                slow = set() if plan.with_slow else left_as_slow(tests, plan.go)
                slow_left += len(slow)
                tests = [t for t in tests if t not in slow]
                # More parts than workers, so that one long test does not hold a worker while the others stand idle.
                parts = 2 * workers if name in SPLIT else 1
                for i in range(parts):
                    label = f"{name} ({i + 1} of {parts})" if parts > 1 else name
                    result.more.append(
                        (label, go_test(binary, package["Dir"], tests[i::parts], env))
                    )
        except Unreadable as error:
            return Result(False, str(error))
        if slow_left:
            plan.left.add(f"{slow_left} slow tests of the client (--slow runs them)")
        result.more.sort(key=lambda job: not job[0].startswith(SPLIT))
        return result

    return job


def packages_job(packages: set[str], workers: int, env: dict[str, str]):
    """Each package's build, which checks its types, and its tests; for channel-core also the client's copies of it."""
    commands = []
    for package in (p for p in (CORE, *BUILD_CORE_IN) if p in packages):
        vitest = [] if package.startswith("pi-") else ["--", f"--maxWorkers={workers}"]
        commands.append(["npm", "--prefix", f"packages/{package}", "test", *vitest])
    if CORE in packages:
        check = "scripts/check-aweb-channel-stdio-bundle.sh"
        commands += [[check], [check, "--artifact", "wake-runner"]]
    return command(".", env, *commands)


# Reads each file as Python, and imports every module of the part: a name that is gone is found where it is imported.
IMPORTS = """
import importlib, pathlib, sys
for file in map(pathlib.Path, sys.argv[1:]):
    compile(file.read_bytes(), str(file), "exec")
for file in sorted(pathlib.Path("src").rglob("*.py")):
    if file.name != "__main__.py":
        importlib.import_module(".".join(file.with_suffix("").parts[1:]).removesuffix(".__init__"))
"""


def installs_of(plan: Plan) -> list[list[str]]:
    """What a fresh work tree has to install first, and the check of what the framework's lock installed."""
    installs = []
    if plan.packages and not (ROOT / "packages/pi-standing/node_modules").is_dir():
        installs.append(["make", "test-node-deps"])
    # The client's tests run the framework from this tree.
    runs_the_framework = plan.framework or plan.go or plan.named
    if runs_the_framework:
        if not (ROOT / "framework/node_modules").is_dir():
            quiet = ["--ignore-scripts", "--no-audit", "--no-fund"]
            installs.append(["npm", "--prefix", "framework", "ci", *quiet])
        # Each time, not only after an install: a run that it stopped leaves node_modules for the next one.
        installs.append(["npm", "--prefix", "framework", "run", "check:installed"])
    return installs


def framework_outside(scratch: Path) -> str:
    """A folder that stands for `framework/` and is in no agent's home, for its tests to start in.

    The framework takes a folder under an agent's home for that agent, and refuses; a developer's tree is there. Some
    tests name a file from the folder that they start in, so it holds a link to each entry of `framework/`.
    """
    folder = scratch / "framework"
    folder.mkdir()
    for entry in (ROOT / "framework").iterdir():
        (folder / entry.name).symlink_to(entry)
    return str(folder)


def jobs_of(plan: Plan, workers: int, env: dict[str, str], scratch: Path) -> list:
    """Each thing to run, with its name. They do not touch each other's files, so they can run at once."""
    jobs = []
    if plan.go or tests_that_name(plan.named):
        jobs.append(
            ("the client's format, vet and builds", go_job(plan, workers, env, scratch))
        )
    outside = framework_outside(scratch) if plan.framework_tests else ""
    for test in sorted(plan.framework_tests):
        node = ["node", "--test", str(ROOT / test)]
        jobs.append((test, command(outside, env, node)))
    if plan.framework:
        checks = [["npm", "run", "validate"], ["npm", "run", "check"]]
        jobs.append(
            ("the framework's validate and check", command("framework", env, *checks))
        )
    if plan.packages:
        label = f"packages: {', '.join(sorted(plan.packages))}"
        jobs.append((label, packages_job(plan.packages, workers, env)))
    for part, files in plan.python.items():
        python = ["uv", "run", "--frozen", "python"]
        inside = [f.removeprefix(part + "/") for f in files]
        commands, label = (
            [[*python, "-c", IMPORTS, *inside]],
            f"{part}: syntax and imports",
        )
        if part == RUNS_WITH_NO_SERVICE:
            commands, label = (
                [*commands, [*python, "-m", "pytest", "-q"]],
                f"{label}, tests",
            )
        jobs.append((label, command(part, env, *commands)))
    for test in sorted(plan.scripts):
        # As `make test-scripts` runs them.
        unittest = [
            "uv",
            "run",
            "--frozen",
            "--project",
            "server",
            "python",
            "-m",
            "unittest",
        ]
        only = ["discover", "-s", "scripts", "-p", PurePosixPath(test).name]
        jobs.append((test, command(".", env, [*unittest, *only])))
    if plan.documents:
        checks = [
            ["bash", "scripts/check-doc-paths.sh"],
            [sys.executable, "scripts/check-doc-links.py"],
        ]
        checks.append(["make", "test-changelog-entries"])
        jobs.append(
            (
                "the documents' paths and links, the changelog",
                command(".", env, *checks),
            )
        )
    return jobs


def run_all(jobs: list, workers: int) -> tuple[Counter, list[str]]:
    """Runs every job, `workers` at a time. Gives the count of the client's tests, and what was red."""
    tests, red = Counter(), []
    with ThreadPoolExecutor(workers) as pool:
        running = {}

        def start(more):
            for label, job in more:
                running[
                    pool.submit(
                        lambda job=job: (time.monotonic(), job(), time.monotonic())
                    )
                ] = label

        start(jobs)
        while running:
            for done in wait(running, return_when=FIRST_COMPLETED).done:
                label = running.pop(done)
                began, result, ended = done.result()
                print(
                    f"  {'ok ' if result.ok else 'RED'} {ended - began:5.0f} s  {label}",
                    flush=True,
                )
                if not result.ok:
                    red.append(label)
                    print(result.said.rstrip()[-6000:], flush=True)
                tests += result.tests
                start(result.more)
    return tests, red


def main(argv: list[str]) -> int:
    refs = [arg for arg in argv[1:] if arg != "--slow"]
    base = refs[0] if refs else os.environ.get("FAST_CHECK_BASE", LINE)
    began, load = time.monotonic(), os.getloadavg()[0]
    workers = workers_at(load) or (
        2 if os.environ.get("FAST_CHECK_ANY_LOAD") == "1" else 0
    )
    if not workers:
        print(
            f"check-fast: not started. The load is {load:.0f}, and above 24 its answer comes late and can be wrong. Wait, or set FAST_CHECK_ANY_LOAD=1."
        )
        return TOO_BUSY
    changed = changed_since(base)
    if changed is None:
        print(
            f"check-fast: this branch has no merge base with {base}. Run: git fetch origin"
        )
        return NO_BASE
    plan = plan_of(changed, lambda path: (ROOT / path).exists(), framework_tests_naming)
    plan.with_slow = "--slow" in argv
    print(
        f"check-fast: {len(changed)} changed files since the merge base with {base}, {workers} at once, load {load:.0f}",
        flush=True,
    )
    with tempfile.TemporaryDirectory(prefix="check-fast-") as scratch:
        env = environment()
        installs = installs_of(plan)
        tests, red = run_all(
            [
                (
                    "install what is missing, and check what is installed",
                    command(".", env, *installs),
                )
            ]
            if installs
            else [],
            workers,
        )
        if not red:
            tests, red = run_all(jobs_of(plan, workers, env, Path(scratch)), workers)
    if tests["left"]:
        plan.left.add(f"{tests['left']} tests of the client that need PostgreSQL")
    if plan.framework and "aweb/cmd/aweb" not in plan.tested:
        plan.left.add("the client's tests that run the framework")
    for path in plan.unfollowed:
        print(f"  not followed: {path}{on_github(path)}")
    load_now = os.getloadavg()[0]
    said = [
        f"check-fast: {'RED' if red else 'green'} in {time.monotonic() - began:.0f} s"
    ]
    if red:
        said.append(f"red: {', '.join(red)}")
        if load_now > 16:
            said.append(
                f"the load is {load_now:.0f}, so run a red test alone before you read it as a fault"
            )
    if tests:
        said.append(
            f"{tests['passed']} tests of the client passed, {tests['skipped']} skipped"
        )
    if plan.left:
        said.append(f"left to the full run: {', '.join(sorted(plan.left))}")
    if plan.unfollowed:
        said.append("this change needs the full gate")
    print("; ".join(said) + ".")
    return exit_of(not red, plan.unfollowed)


if __name__ == "__main__":
    sys.exit(main(sys.argv))

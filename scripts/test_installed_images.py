"""Controls for scripts/e2e/installed_images.py: the installed lane's images and reader, built once from the
candidate's committed tree, each image named by the id its own build wrote and read back as linux/amd64."""

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "e2e"))

import installed_images as images  # noqa: E402

COMMIT = "6817858dce1a9045ac6b6742e7ab7b47fe805b08"
RECIPES = (
    "awid/Dockerfile.release",
    "server/Dockerfile",
    "scripts/e2e/installed/person.Dockerfile",
    "scripts/e2e/installed/operator.Dockerfile",
    "scripts/e2e/installed/machine.Dockerfile",
)

# The person image's whole installed-package table, as its recipe writes it with dpkg-query.
PACKAGES = (
    "ca-certificates\t20261130ubuntu0.24.04.1\tall\n"
    "dbus\t1.14.10-4ubuntu4.2\tamd64\n"
    "dbus-bin\t1.14.10-4ubuntu4.2\tamd64\n"
    "dbus-daemon\t1.14.10-4ubuntu4.2\tamd64\n"
    "dbus-user-session\t1.14.10-4ubuntu4.2\tamd64\n"
    "gnome-keyring\t46.1-2ubuntu0.2\tamd64\n"
    "libdbus-1-3\t1.14.10-4ubuntu4.2\tamd64\n"
    "libsecret-1-0\t0.21.4-1build3\tamd64\n"
    "libsecret-tools\t0.21.4-1build3\tamd64\n"
)


RUN_LABEL = "aweb-candidate-cb88-run"


def build_all(*args, **kwargs):
    kwargs.setdefault("environ", {"AWEB_CANDIDATE_RESOURCE_LABEL": RUN_LABEL})
    return images.build_all(*args, **kwargs)


class Docker:
    """A scripted builder: each build writes its --iidfile; inspect answers ARCH for that id."""

    def __init__(
        self,
        arch="linux/amd64",
        fail=None,
        wrong_id=False,
        packages=PACKAGES,
        hang=(),
        remains=False,
        raises=None,
        table_bytes=None,
    ):
        self.calls, self.arch, self.fail, self.wrong_id, self.built = (
            [],
            arch,
            fail or (),
            wrong_id,
            0,
        )
        self.packages, self.hang, self.remains = packages, hang, remains
        self.raises, self.table_bytes = raises or {}, table_bytes
        self.created, self.owner, self.owned_at_create = None, None, None

    def __call__(self, argv, **kwargs):
        self.calls.append(list(argv))
        text = " ".join(argv)
        if any(fragment in text for fragment in self.fail):
            return subprocess.CompletedProcess(argv, 1, "", "scripted failure")
        if argv[:2] == ["git", "-C"] and "archive" in argv:
            out = Path(argv[argv.index("-o") + 1])
            out.write_bytes(b"")
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[:2] == ["git", "-C"] and "rev-parse" in argv:
            return subprocess.CompletedProcess(argv, 0, COMMIT + "\n", "")
        if argv[:2] == ["tar", "-xf"]:
            into = Path(argv[argv.index("-C") + 1])
            for recipe in RECIPES:
                (into / recipe).parent.mkdir(parents=True, exist_ok=True)
                (into / recipe).write_text(f"FROM {recipe}\n", encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[:2] == ["docker", "build"]:
            self.built += 1
            Path(argv[argv.index("--iidfile") + 1]).write_text(
                f"sha256:{self.built:064x}", encoding="ascii"
            )
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[:3] == ["docker", "image", "inspect"]:
            iid = argv[-1]
            shown = "sha256:" + "f" * 64 if self.wrong_id else iid
            return subprocess.CompletedProcess(argv, 0, f"{shown} {self.arch}\n", "")
        if argv[0] == "docker" and argv[1] in self.raises:
            raise self.raises[argv[1]]
        if any(argv[:2] == ["docker", verb] for verb in self.hang):
            raise subprocess.TimeoutExpired(argv, kwargs.get("timeout"), b"part", b"")
        if argv[:2] == ["docker", "create"]:
            self.created = argv[argv.index("--name") + 1]
            self.owned_at_create = self.owner is not None and self.owner.exists()
            return subprocess.CompletedProcess(argv, 0, "c0ffee\n", "")
        if argv[:2] == ["docker", "cp"]:
            if self.table_bytes is not None:
                Path(argv[-1]).write_bytes(self.table_bytes)
            else:
                Path(argv[-1]).write_text(self.packages, encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[:3] == ["docker", "ps", "-a"]:
            shown = f"{self.created}\n" if self.remains and self.created else ""
            return subprocess.CompletedProcess(argv, 0, shown, "")
        if argv[0] == "go":
            self.go_kwargs = kwargs
            Path(argv[argv.index("-o") + 1]).write_bytes(b"\x7fELF reader")
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, "", "")


class Build(unittest.TestCase):
    def setUp(self):
        self.out = Path(tempfile.mkdtemp()) / "images"

    def test_every_image_is_built_once_from_the_committed_tree_and_named_by_its_own_id(
        self,
    ):
        docker = Docker()
        record = build_all(Path("/repo"), self.out, run=docker)
        self.assertEqual(record["commit"], COMMIT)
        self.assertEqual(
            sorted(record["images"]),
            ["awid", "machine", "operator", "person", "server"],
        )
        builds = [c for c in docker.calls if c[:2] == ["docker", "build"]]
        self.assertEqual(len(builds), 5)
        for name, entry in record["images"].items():
            self.assertRegex(entry["image_id"], r"^sha256:[0-9a-f]{64}$")
            self.assertEqual(entry["platform"], "linux/amd64")
        source = str(self.out / "source")
        awid = next(c for c in builds if "awid/Dockerfile.release" in " ".join(c))
        self.assertEqual(awid[-1], source)
        server = next(c for c in builds if "server/Dockerfile" in " ".join(c))
        self.assertEqual(server[-1], source)
        operator = next(
            c for c in builds if str(self.out / "operator" / "Dockerfile") in c
        )
        self.assertIn(f"PYTHON_IMAGE={images.PYTHON_IMAGE}", operator)
        self.assertIn(f"UV_IMAGE={images.UV_IMAGE}", operator)
        machine = next(
            c for c in builds if str(self.out / "machine" / "Dockerfile") in c
        )
        self.assertEqual(machine[-1], str(self.out / "machine"))
        for arg in (
            f"NODE_IMAGE={images.MACHINE_NODE_IMAGE}",
            f"UV_IMAGE={images.MACHINE_UV_IMAGE}",
            f"HERMES_SOURCE_SHA={images.HERMES_SOURCE_SHA}",
            f"HERMES_PYTHON={images.HERMES_PYTHON}",
        ):
            self.assertIn(arg, machine)
        for build in builds:
            self.assertIn("linux/amd64", build)
        archive = next(c for c in docker.calls if "archive" in c)
        self.assertIn(COMMIT, archive)
        self.assertEqual(json.loads((self.out / "images.json").read_text()), record)

    def test_the_reader_is_built_from_the_committed_tree_for_linux_amd64(self):
        docker = Docker()
        record = build_all(Path("/repo"), self.out, run=docker)
        go = next(c for c in docker.calls if c[0] == "go")
        self.assertIn("./aweb/cmd/founder-read", go)
        self.assertRegex(record["founder_read"]["sha256"], r"^[0-9a-f]{64}$")
        env, cwd = docker.go_kwargs["env"], docker.go_kwargs["cwd"]
        self.assertEqual(
            (env["CGO_ENABLED"], env["GOOS"], env["GOARCH"]), ("0", "linux", "amd64")
        )
        self.assertEqual(cwd, self.out / "source" / "cli" / "go")

    def test_a_build_whose_image_is_not_linux_amd64_or_not_its_own_id_is_refused(self):
        with self.assertRaises(images.BuildFailed):
            build_all(Path("/repo"), self.out, run=Docker(arch="linux/arm64"))
        with self.assertRaises(images.BuildFailed):
            build_all(
                Path(tempfile.mkdtemp()) / "x",
                Path(tempfile.mkdtemp()) / "y",
                run=Docker(wrong_id=True),
            )

    def test_a_failed_build_stops_the_lane_with_its_name(self):
        with self.assertRaises(images.BuildFailed) as raised:
            build_all(Path("/repo"), self.out, run=Docker(fail=("server/Dockerfile",)))
        self.assertIn("server", str(raised.exception))

    def test_the_person_image_s_whole_package_table_is_read_from_that_image_and_kept(
        self,
    ):
        docker = Docker()
        docker.owner = self.out / "person-packages.owner.json"
        record = build_all(Path("/repo"), self.out, run=docker)
        self.assertTrue(docker.owned_at_create)
        person = record["images"]["person"]
        kept = self.out / "person-packages.tsv"
        self.assertEqual(kept.read_text(encoding="utf-8"), PACKAGES)
        self.assertEqual(
            person["packages"]["sha256"], hashlib.sha256(PACKAGES.encode()).hexdigest()
        )
        self.assertIn(
            ["libdbus-1-3", "1.14.10-4ubuntu4.2", "amd64"], person["packages"]["table"]
        )
        self.assertEqual(len(person["packages"]["table"]), 9)
        create = next(c for c in docker.calls if c[:2] == ["docker", "create"])
        self.assertEqual(create[-1], person["image_id"])
        self.assertEqual(create[create.index("--platform") + 1], "linux/amd64")
        self.assertEqual(create[create.index("--network") + 1], "none")
        name = create[create.index("--name") + 1]
        labels = [create[i + 1] for i, a in enumerate(create) if a == "--label"]
        label = f"aweb.installed.reader={name}"
        self.assertEqual(labels, [f"aweb.candidate-gate={RUN_LABEL}", label])
        owner = json.loads((self.out / "person-packages.owner.json").read_text())
        self.assertEqual(owner, {"name": name, "labels": labels})
        verbs = [
            c[1]
            for c in docker.calls
            if c[0] == "docker" and c[1] in ("create", "cp", "rm", "ps", "start", "run")
        ]
        self.assertEqual(verbs, ["create", "cp", "rm", "ps"])
        cp = next(c for c in docker.calls if c[:2] == ["docker", "cp"])
        self.assertEqual(cp[2], f"{name}:/etc/person-packages.tsv")
        absence = next(c for c in docker.calls if c[:3] == ["docker", "ps", "-a"])
        self.assertIn(f"label={label}", absence)
        operator = next(
            i
            for i, c in enumerate(docker.calls)
            if str(self.out / "operator" / "Dockerfile") in c
        )
        self.assertLess(docker.calls.index(cp), operator)
        self.assertEqual(json.loads((self.out / "images.json").read_text()), record)

    def test_a_missing_or_unreadable_package_table_fails_and_still_removes_the_reader(
        self,
    ):
        cases = {
            "empty": Docker(packages=""),
            "no gnome-keyring": Docker(
                packages=PACKAGES.replace("gnome-keyring\t", "gnome-keyrinx\t")
            ),
            "a short row": Docker(packages=PACKAGES.replace("\tamd64\n", "\n", 1)),
            "a failed copy": Docker(fail=("docker cp",)),
            "a timed-out create": Docker(hang=("create",)),
            "a timed-out copy": Docker(hang=("cp",)),
        }
        for case, docker in cases.items():
            with self.subTest(case=case):
                out = Path(tempfile.mkdtemp()) / "images"
                with self.assertRaises(images.BuildFailed) as raised:
                    build_all(Path("/repo"), out, run=docker)
                self.assertIn("person", str(raised.exception))
                verbs = [
                    c[1]
                    for c in docker.calls
                    if c[:2] in (["docker", "rm"], ["docker", "ps"])
                ]
                self.assertEqual(verbs, ["rm", "ps"])
                self.assertFalse(
                    any(c[:2] == ["docker", "start"] for c in docker.calls)
                )
                self.assertFalse((out / "images.json").exists())
                self.assertTrue((out / "person-packages.owner.json").exists())

    def test_an_unexpected_client_or_file_failure_still_removes_the_reader(self):
        cases = {
            "a broken copy": Docker(raises={"cp": OSError("broken pipe")}),
            "an undecodable table": Docker(table_bytes=b"dbus\t\xff\xfe\tamd64\n"),
            "a broken create": Docker(raises={"create": OSError("connection reset")}),
        }
        for case, docker in cases.items():
            with self.subTest(case=case):
                out = Path(tempfile.mkdtemp()) / "images"
                with self.assertRaises(images.BuildFailed) as raised:
                    build_all(Path("/repo"), out, run=docker)
                self.assertIn("person", str(raised.exception))
                verbs = [
                    c[1]
                    for c in docker.calls
                    if c[:2] in (["docker", "rm"], ["docker", "ps"])
                ]
                self.assertEqual(verbs, ["rm", "ps"])

    def test_removal_and_absence_are_each_attempted_when_the_other_fails(self):
        for case, raises, unknown in (
            ("a broken removal", {"rm": OSError("rm broke")}, False),
            ("a broken absence readback", {"ps": OSError("ps broke")}, True),
        ):
            with self.subTest(case=case):
                docker = Docker(raises=raises)
                out = Path(tempfile.mkdtemp()) / "images"
                if unknown:
                    with self.assertRaises(images.BuildFailed) as raised:
                        build_all(Path("/repo"), out, run=docker)
                    self.assertIn("absence is unknown", str(raised.exception))
                else:
                    build_all(Path("/repo"), out, run=docker)
                self.assertEqual(
                    [
                        c[1]
                        for c in docker.calls
                        if c[:2] in (["docker", "rm"], ["docker", "ps"])
                    ],
                    ["rm", "ps"],
                )

    def test_a_reader_with_no_surviving_cleanup_owner_is_never_created(self):
        docker = Docker()
        with self.assertRaises(images.BuildFailed) as raised:
            build_all(Path("/repo"), self.out, run=docker, environ={})
        self.assertIn("AWEB_CANDIDATE_RESOURCE_LABEL", str(raised.exception))
        self.assertFalse(any(c[:2] == ["docker", "create"] for c in docker.calls))

    def test_a_reader_still_present_after_removal_fails_the_lane(self):
        with self.assertRaises(images.BuildFailed) as raised:
            build_all(Path("/repo"), self.out, run=Docker(remains=True))
        self.assertIn("remains", str(raised.exception))

    def test_a_later_build_failure_keeps_the_person_package_table(self):
        with self.assertRaises(images.BuildFailed):
            build_all(
                Path("/repo"),
                self.out,
                run=Docker(fail=(str(self.out / "operator" / "Dockerfile"),)),
            )
        self.assertEqual(
            (self.out / "person-packages.tsv").read_text(encoding="utf-8"), PACKAGES
        )

    def test_the_committed_person_recipe_pins_no_package_version_and_records_every_package(
        self,
    ):
        recipe = (
            Path(__file__).resolve().parent / "e2e" / "installed" / "person.Dockerfile"
        ).read_text(encoding="utf-8")
        install = recipe[recipe.index("apt-get install") : recipe.index("rm -rf")]
        self.assertNotRegex(install, r"[a-z0-9.+-]+=[0-9]")
        for package in (
            "gnome-keyring",
            "libsecret-tools",
            "dbus-user-session",
            "dbus",
            "ca-certificates",
        ):
            self.assertRegex(install, rf"\s{re.escape(package)}\s")
        self.assertIn(
            "dpkg-query -W -f='${Package}\\t${Version}\\t${Architecture}\\n' > /etc/person-packages.tsv",
            recipe,
        )
        self.assertIn("FROM docker.io/library/ubuntu@sha256:", recipe)

    def test_the_output_directory_is_made_once(self):
        build_all(Path("/repo"), self.out, run=Docker())
        with self.assertRaises(FileExistsError):
            build_all(Path("/repo"), self.out, run=Docker())


if __name__ == "__main__":
    unittest.main()


class HermesPins(unittest.TestCase):
    """The machine's Hermes is the one the Hermes stage runs: the Makefile's HERMES_SOURCE_SHA and the stage
    image's Python, so the repository pins Hermes in one place."""

    def test_the_machine_s_hermes_is_the_makefile_s_and_the_stage_s(self):
        root = Path(__file__).resolve().parents[1]
        makefile = (root / "Makefile").read_text(encoding="utf-8")
        self.assertIn(f"HERMES_SOURCE_SHA := {images.HERMES_SOURCE_SHA}\n", makefile)
        stage = (root / "scripts" / "e2e" / "user_paths_hermes.Dockerfile").read_text(
            encoding="utf-8"
        )
        self.assertIn(f"ARG HERMES_PYTHON={images.HERMES_PYTHON}\n", stage)


class CommittedRecipes(unittest.TestCase):
    """Every recipe and context comes from the committed export: a working-tree change to a recipe is never
    built, and the record names each recipe's digest and the source tree."""

    def setUp(self):
        self.repo = Path(tempfile.mkdtemp()) / "repo"
        recipes = self.repo / "scripts" / "e2e" / "installed"
        recipes.mkdir(parents=True)
        for name in ("person.Dockerfile", "operator.Dockerfile", "machine.Dockerfile"):
            (recipes / name).write_text(f"FROM committed-{name}\n", encoding="utf-8")
        for recipe in ("awid/Dockerfile.release", "server/Dockerfile"):
            (self.repo / recipe).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / recipe).write_text(f"FROM {recipe}\n", encoding="utf-8")
        for directory in ("awid", "server", "key-holder", "mailbox-verifier", "cli/go"):
            (self.repo / directory).mkdir(parents=True, exist_ok=True)
            (self.repo / directory / "README").write_text(directory, encoding="utf-8")
        for argv in (
            ["init", "-q"],
            ["add", "-A"],
            [
                "-c",
                "user.email=t@example.test",
                "-c",
                "user.name=t",
                "commit",
                "-qm",
                "fixture",
            ],
        ):
            subprocess.run(
                ["git", "-C", str(self.repo), *argv], check=True, capture_output=True
            )
        for name in ("person.Dockerfile", "operator.Dockerfile", "machine.Dockerfile"):
            (recipes / name).write_text("FROM uncommitted\n", encoding="utf-8")
        self.out = Path(tempfile.mkdtemp()) / "images"

    def runner(self):
        docker = Docker()

        def run(argv, **kwargs):
            if argv[0] in ("git", "tar"):
                return subprocess.run(argv, **kwargs)
            if argv[:2] == ["docker", "build"]:
                context = Path(argv[-1])
                dockerfile = Path(argv[argv.index("-f") + 1])
                self.built[
                    dockerfile.name if dockerfile.name != "Dockerfile" else context.name
                ] = (
                    dockerfile.read_text(encoding="utf-8")
                    if dockerfile.exists()
                    else None
                )
            return docker(argv, **kwargs)

        self.built = {}
        return run

    def test_a_drifted_working_recipe_is_never_built_and_the_record_names_the_committed_one(
        self,
    ):
        record = build_all(self.repo, self.out, run=self.runner())
        self.assertEqual(self.built["person"], "FROM committed-person.Dockerfile\n")
        self.assertEqual(self.built["operator"], "FROM committed-operator.Dockerfile\n")
        self.assertEqual(self.built["machine"], "FROM committed-machine.Dockerfile\n")
        tree = subprocess.run(
            ["git", "-C", str(self.repo), "rev-parse", "HEAD^{tree}"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        self.assertEqual(record["source_tree"], tree)
        committed = hashlib.sha256(b"FROM committed-person.Dockerfile\n").hexdigest()
        self.assertEqual(record["images"]["person"]["recipe_sha256"], committed)

    def test_each_build_keeps_its_whole_output(self):
        build_all(self.repo, self.out, run=self.runner())
        for name in ("awid", "server", "person", "operator", "machine"):
            self.assertTrue((self.out / f"{name}.build.log").exists(), name)


class Deadline(unittest.TestCase):
    """The images share the lane's deadline: each call gets no more than what is left, and none starts after it."""

    class Clock:
        def __init__(self, now):
            self.now = now

        def monotonic(self):
            return self.now

    def test_every_call_is_bounded_by_what_is_left_of_the_lane(self):
        docker = Docker()
        timeouts = []

        def run(argv, **kwargs):
            timeouts.append(kwargs["timeout"])
            return docker(argv, **kwargs)

        build_all(
            Path("/repo"),
            Path(tempfile.mkdtemp()) / "images",
            run=run,
            deadline=100,
            clock=self.Clock(30),
        )
        self.assertTrue(timeouts)
        self.assertTrue(all(timeout <= 70 for timeout in timeouts))

    def test_nothing_starts_once_the_deadline_has_passed(self):
        docker = Docker()
        with self.assertRaises(images.BuildFailed):
            build_all(
                Path("/repo"),
                Path(tempfile.mkdtemp()) / "images",
                run=docker,
                deadline=100,
                clock=self.Clock(100),
            )
        self.assertEqual(docker.calls, [])


class TimedOutBuild(unittest.TestCase):
    def test_a_build_that_times_out_keeps_its_partial_output_and_says_its_completion_is_unknown(
        self,
    ):
        docker = Docker()

        def run(argv, **kwargs):
            if argv[:2] == ["docker", "build"] and "server/Dockerfile" in " ".join(
                argv
            ):
                raise subprocess.TimeoutExpired(
                    argv,
                    kwargs["timeout"],
                    output="step 3/9 partial out",
                    stderr="partial err",
                )
            return docker(argv, **kwargs)

        out = Path(tempfile.mkdtemp()) / "images"
        with self.assertRaises(images.BuildFailed) as raised:
            build_all(Path("/repo"), out, run=run)
        self.assertIn("server", str(raised.exception))
        log = (out / "server.build.log").read_text()
        self.assertIn("step 3/9 partial out", log)
        self.assertIn("partial err", log)
        self.assertIn("completion: unknown", log)
        self.assertNotIn("exit:", log)


class BaseDefaults(unittest.TestCase):
    """Each base image an installed Dockerfile builds FROM has a default (no InvalidDefaultArgInFrom warning),
    and that default is the pin installed_images.py passes, so the two cannot drift apart."""

    def test_each_from_argument_defaults_to_its_pin(self):
        installed = Path(__file__).resolve().parent / "e2e" / "installed"
        for name, pins in (
            (
                "operator.Dockerfile",
                {"PYTHON_IMAGE": images.PYTHON_IMAGE, "UV_IMAGE": images.UV_IMAGE},
            ),
            (
                "machine.Dockerfile",
                {
                    "NODE_IMAGE": images.MACHINE_NODE_IMAGE,
                    "UV_IMAGE": images.MACHINE_UV_IMAGE,
                },
            ),
        ):
            text = (installed / name).read_text(encoding="utf-8")
            for argument, pin in pins.items():
                with self.subTest(dockerfile=name, argument=argument):
                    self.assertIn(f"\nARG {argument}={pin}\n", text)

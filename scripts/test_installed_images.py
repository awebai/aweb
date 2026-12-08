"""Controls for scripts/e2e/installed_images.py: the installed lane's images and reader, built once from the
candidate's committed tree, each image named by the id its own build wrote and read back as linux/amd64."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "e2e"))

import installed_images as images  # noqa: E402

COMMIT = "6817858dce1a9045ac6b6742e7ab7b47fe805b08"


class Docker:
    """A scripted builder: each build writes its --iidfile; inspect answers ARCH for that id."""

    def __init__(self, arch="linux/amd64", fail=None, wrong_id=False):
        self.calls, self.arch, self.fail, self.wrong_id, self.built = (
            [],
            arch,
            fail or (),
            wrong_id,
            0,
        )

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
        record = images.build_all(Path("/repo"), self.out, run=docker)
        self.assertEqual(record["commit"], COMMIT)
        self.assertEqual(
            sorted(record["images"]), ["awid", "operator", "person", "server"]
        )
        builds = [c for c in docker.calls if c[:2] == ["docker", "build"]]
        self.assertEqual(len(builds), 4)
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
        for build in builds:
            self.assertIn("linux/amd64", build)
        archive = next(c for c in docker.calls if "archive" in c)
        self.assertIn(COMMIT, archive)
        self.assertEqual(json.loads((self.out / "images.json").read_text()), record)

    def test_the_reader_is_built_from_the_committed_tree_for_linux_amd64(self):
        docker = Docker()
        record = images.build_all(Path("/repo"), self.out, run=docker)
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
            images.build_all(Path("/repo"), self.out, run=Docker(arch="linux/arm64"))
        with self.assertRaises(images.BuildFailed):
            images.build_all(
                Path(tempfile.mkdtemp()) / "x",
                Path(tempfile.mkdtemp()) / "y",
                run=Docker(wrong_id=True),
            )

    def test_a_failed_build_stops_the_lane_with_its_name(self):
        with self.assertRaises(images.BuildFailed) as raised:
            images.build_all(
                Path("/repo"), self.out, run=Docker(fail=("server/Dockerfile",))
            )
        self.assertIn("server", str(raised.exception))

    def test_the_output_directory_is_made_once(self):
        images.build_all(Path("/repo"), self.out, run=Docker())
        with self.assertRaises(FileExistsError):
            images.build_all(Path("/repo"), self.out, run=Docker())


if __name__ == "__main__":
    unittest.main()

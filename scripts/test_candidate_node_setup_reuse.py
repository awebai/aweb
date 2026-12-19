"""Node dependencies are prepared once per gate run."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class NodeSetupReuseTests(unittest.TestCase):
    def exercise(self, stages):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "bin"
            binary.mkdir()
            make = binary / "make"
            make.write_text('#!/bin/sh\nprintf "%s\\n" "$1" >> "$CALLS"\n')
            make.chmod(0o755)
            docker = binary / "docker"
            docker.write_text("#!/bin/sh\nexit 0\n")
            docker.chmod(0o755)
            env = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ["PATH"])
            env.update(
                CANDIDATE_LOG_DIR=str(root),
                CALLS=str(root / "calls"),
                BUILDX_BUILDER="fixture-only",
            )
            result = subprocess.run(
                ["bash", str(ROOT / "scripts/candidate-suite.sh"), stages],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            return (
                result,
                (root / "calls").read_text().splitlines(),
                (root / "summary.tsv").read_text(),
                (root / "unit.log").read_text(),
            )

    def test_candidate_preparation_installs_every_core_bundle(self):
        # Exercise the actual Make owner and npm, offline, with locked local
        # packages. The real provenance checker must resolve the new adapter
        # as well as the released channel and Pi bundles.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "Makefile").write_bytes((ROOT / "Makefile").read_bytes())
            (root / "mk").mkdir()
            (root / "mk/node.mk").write_bytes((ROOT / "mk/node.mk").read_bytes())
            (root / "scripts").mkdir()
            checker = root / "scripts/check-node-build-provenance.mjs"
            checker.write_bytes(
                (ROOT / "scripts/check-node-build-provenance.mjs").read_bytes()
            )
            for project in ("server", "awid"):
                (root / project).mkdir()
                (root / project / "pyproject.toml").write_text('version = "0.0.0"\n')
            for name in (
                "channel-core",
                "channel",
                "channel-standing",
                "pi-extension",
                "pi-standing",
            ):
                package = root / "packages" / name
                package.mkdir(parents=True)
                manifest = {"name": "@awebai/" + name, "version": "1.0.0"}
                packages = {"": dict(manifest)}
                if name != "channel-core":
                    dependency = {"@awebai/channel-core": "file:../channel-core"}
                    manifest["devDependencies"] = dependency
                    packages[""]["devDependencies"] = dependency
                    packages["../channel-core"] = {
                        "name": "@awebai/channel-core",
                        "version": "1.0.0",
                    }
                    packages["node_modules/@awebai/channel-core"] = {
                        "resolved": "../channel-core",
                        "link": True,
                    }
                (package / "package.json").write_text(json.dumps(manifest))
                (package / "package-lock.json").write_text(
                    json.dumps(
                        {
                            "name": manifest["name"],
                            "version": "1.0.0",
                            "lockfileVersion": 3,
                            "packages": packages,
                        }
                    )
                )
            environment = dict(
                os.environ,
                npm_config_offline="true",
                npm_config_cache=str(root / "cache"),
            )
            installed = subprocess.run(
                ["make", "--no-print-directory", "_candidate-node-deps"],
                cwd=root,
                env=environment,
                text=True,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(
                installed.returncode, 0, installed.stdout + installed.stderr
            )
            checked = subprocess.run(
                ["node", str(checker)],
                cwd=root,
                env=environment,
                text=True,
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
            self.assertIn(
                "packages/channel-standing: @awebai/channel-core ->", checked.stdout
            )
            self.assertIn(
                "packages/pi-standing: @awebai/channel-core ->", checked.stdout
            )

    def test_later_artifact_stage_reuses_the_successful_unit_node_setup(self):
        result, calls, summary, _ = self.exercise("unit artifacts")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls.count("_candidate-node-deps"), 1)
        self.assertIn("artifacts\tPASSED\tartifacts.log", summary)


if __name__ == "__main__":
    unittest.main()

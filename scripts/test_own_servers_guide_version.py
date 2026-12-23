"""The own-servers guide installs the version its own commit carries.

The guide clones an own-servers-vX.Y.Z tag, cut on the commit that carries
it, so the tag the guide names must be the server version in that commit.
A server version bump without the guide's (or the reverse) fails here, not on
a customer's server. Run: python3 -m unittest test_own_servers_guide_version
"""

import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs" / "own-servers-install.md"
CLONE = re.compile(
    r"^git clone -b (own-servers-v(\S+)) https://github\.com/awebai/aweb\.git$", re.M
)


def server_version():
    with (ROOT / "server" / "pyproject.toml").open("rb") as manifest:
        return tomllib.load(manifest)["project"]["version"]


def clones(text):
    return CLONE.findall(text)


class GuideVersion(unittest.TestCase):
    def test_the_guide_clones_the_tag_of_this_commits_server_version(self):
        found = clones(GUIDE.read_text())
        self.assertEqual(len(found), 1, found)
        tag, version = found[0]
        self.assertEqual(version, server_version(), tag)
        self.assertIn(f"this version of aweb, {version}:", GUIDE.read_text())

    def test_a_guide_naming_another_version_or_a_branch_is_caught(self):
        version = server_version()
        stale = "git clone -b own-servers-v0.0.1 https://github.com/awebai/aweb.git\n"
        branch = "git clone -b one-organisation https://github.com/awebai/aweb.git\n"
        self.assertNotEqual(clones(stale)[0][1], version)
        self.assertEqual(clones(branch), [])


if __name__ == "__main__":
    unittest.main()

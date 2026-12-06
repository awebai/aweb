"""Controls for the link entry's stack side."""

import subprocess
import unittest

from test_user_paths_person import load_user_paths_aweb


class ServerRowDatabase(unittest.TestCase):
    """server_row reads the aweb database unless told the link database; the
    connection it runs names exactly that database, and no other name is
    accepted."""

    def setUp(self):
        self.lane = load_user_paths_aweb()
        self.ran = []
        self.saved = self.lane.subprocess.run

        def record(argv, **_):
            self.ran.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout="null\n", stderr="")

        self.lane.subprocess.run = record

    def tearDown(self):
        self.lane.subprocess.run = self.saved

    def connected_to(self):
        program = self.ran[-1][2]
        return program.split("postgres:5432/", 1)[1].split("'", 1)[0]

    def test_the_default_is_the_aweb_database(self):
        self.lane.server_row("SELECT 1")
        self.assertEqual(self.connected_to(), "aweb")

    def test_the_link_database_is_selected_by_name(self):
        self.lane.server_row("SELECT $1::text", "x", database="link")
        self.assertEqual(self.connected_to(), "link")
        self.assertEqual(self.ran[-1][3:], ["SELECT $1::text", "x"])

    def test_no_other_database_is_accepted(self):
        with self.assertRaises(ValueError):
            self.lane.server_row("SELECT 1", database="postgres")
        self.assertEqual(self.ran, [])


if __name__ == "__main__":
    unittest.main()

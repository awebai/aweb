"""Controls for check_version: the installed aweb's `version --json`, before any case acts, is exactly its four
fields, naming the receipt's version and source revision (scripts/build-aweb-dev-pair.sh stamps both)."""

import json
import unittest

import founder_journey as fj

VERSION, REVISION = "0.0.0-dev.6817858d", "6817858dce1a9045ac6b6742e7ab7b47fe805b08"
ANSWER = {
    "version": VERSION,
    "commit": REVISION,
    "commit_repo": "github.com/awebai/aweb",
    "built": "",
}


class Version(unittest.TestCase):
    def test_the_installed_aweb_names_the_receipt_s_version_and_revision(self):
        fj.check_version(json.dumps(ANSWER) + "\n", 0, VERSION, REVISION)

    def test_any_other_answer_is_refused(self):
        for answer, code in (
            ({**ANSWER, "version": "0.0.0-dev.21c5c074"}, 0),
            ({**ANSWER, "commit": "f" * 40}, 0),
            ({**ANSWER, "commit_repo": "github.com/someone/fork"}, 0),
            ({k: v for k, v in ANSWER.items() if k != "built"}, 0),
            ({**ANSWER, "extra": 1}, 0),
            (ANSWER, 1),
        ):
            with self.assertRaises(fj.Unexpected):
                fj.check_version(json.dumps(answer) + "\n", code, VERSION, REVISION)
        for text in (
            "",
            "not json\n",
            json.dumps(ANSWER) + "\n" + json.dumps(ANSWER) + "\n",
        ):
            with self.assertRaises(fj.Unexpected):
                fj.check_version(text, 0, VERSION, REVISION)


if __name__ == "__main__":
    unittest.main()

"""The attended person steps of the user-path stack (user_paths_aweb.PERSON_STEPS).

The steps are data an attended entry renders for a person at a terminal and
checks afterwards: these tests hold them to the native client they name. Every
argument list must parse against the head's own aweb, every placeholder must be
known before the step that uses it, and what the attendee is told they will see
must be the native client's own text.
"""

import importlib.util
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
NATIVE_SOURCE = ROOT / "cli/go/aweb/cmd/aweb"


def load_user_paths_aweb():
    saved = os.environ.get("AWEB_BIN")
    os.environ["AWEB_BIN"] = "/unused"
    try:
        spec = importlib.util.spec_from_file_location(
            "user_paths_aweb", ROOT / "scripts/e2e/user_paths_aweb.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        if saved is None:
            del os.environ["AWEB_BIN"]
        else:
            os.environ["AWEB_BIN"] = saved


lane = load_user_paths_aweb()
PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")


def output_fields(type_name):
    """The complete JSON names of one native output struct."""
    found = re.search(
        r"^type %s struct \{\n(.*?)^\}" % re.escape(type_name),
        native_source(),
        re.S | re.M,
    )
    if found is None:
        raise AssertionError(f"no native output type {type_name}")
    return {
        name.split(",")[0] for name in re.findall(r'`json:"([^"]+)"', found.group(1))
    }


def all_output_fields():
    return {
        name.split(",")[0] for name in re.findall(r'`json:"([^"]+)"', native_source())
    }


def native_source():
    return "\n".join(
        path.read_text()
        for path in NATIVE_SOURCE.glob("*.go")
        if not path.name.endswith("_test.go")
    )


def placeholders(text):
    return set(PLACEHOLDER.findall(text))


def example_values():
    """One value per placeholder, shaped as the native client parses it."""
    values = {name: "example" for name in lane.PERSON_STEP_INPUTS}
    for step in lane.PERSON_STEPS:
        for name in step["keep"]:
            values[name] = "example"
    values.update(
        domain="customer.test",
        registry="http://awid:8010",
        service="http://server.localhost:8000/api",
        team_id="crew:customer.test",
        person="did:aw:3YDAM5ZLRKg7eHH1Zs6sSMwkga8w",
        machine="did:aw:3YDAM5ZLRKg7eHH1Zs6sSMwkga8w",
        person_key="did:key:z6Mkp2o8wPSdEFHyxnFbci7jjoK5LEFcQNF8Tv7gCs2uy1pm",
    )
    for name in values:
        if name.endswith("_home") or name.endswith("_file"):
            values[name] = "/tmp/" + name
    return values


class PersonStepsTests(unittest.TestCase):
    def test_every_step_names_its_actor_and_whether_a_person_attends(self):
        actors = {"person", "root", "team", "machine"}
        for step in lane.PERSON_STEPS:
            self.assertIn(step["actor"], actors, step["name"])
            self.assertIsInstance(step["attended"], bool, step["name"])
            if step["actor"] == "person":
                self.assertTrue(step["attended"], step["name"])
            if not step["attended"]:
                self.assertEqual(step["sees"], [], step["name"])

    def test_a_person_command_selects_the_person_and_no_home(self):
        for step in lane.PERSON_STEPS:
            argv = step["argv"]
            if step["actor"] == "person":
                self.assertNotIn("--identity-home", argv, step["name"])
                if argv[:3] != ["id", "human", "init"]:
                    self.assertEqual(
                        argv[argv.index("--human") + 1], "{person}", step["name"]
                    )
                    self.assertEqual(
                        argv[argv.index("--human-domain") + 1], "{domain}", step["name"]
                    )
            else:
                self.assertEqual(
                    argv[:2],
                    ["--identity-home", "{%s_home}" % step["actor"]],
                    step["name"],
                )
                self.assertNotIn("--human", argv, step["name"])

    def test_no_step_takes_prints_or_stores_a_passphrase(self):
        for step in lane.PERSON_STEPS:
            text = " ".join(
                step["argv"] + list(step["keep"]) + list(step["keep"].values())
            )
            self.assertNotIn("passphrase", text.lower(), step["name"])
        self.assertNotIn("passphrase", lane.PERSON_FIXTURE_LABEL.split(":")[0].lower())

    def test_every_placeholder_is_known_before_the_step_that_uses_it(self):
        known = set(lane.PERSON_STEP_INPUTS)
        for step in lane.PERSON_STEPS:
            used = set()
            signs = step["signs"] or dict(operation="")
            for part in step["argv"] + step["sees"] + [signs["operation"]]:
                used |= placeholders(part)
            self.assertEqual(used - known, set(), step["name"])
            known |= set(step["keep"])

    def test_a_kept_output_is_a_field_of_the_commands_own_output(self):
        for step in lane.PERSON_STEPS:
            if not step["keep"]:
                self.assertIsNone(step["output"], step["name"])
                continue
            self.assertIn("--json", step["argv"], step["name"])
            fields = output_fields(step["output"])
            for field in step["keep"].values():
                self.assertIn(field, fields, f"{step['name']}: {step['output']}")

    def test_the_output_check_rejects_a_field_of_another_command(self):
        init = lane.PERSON_STEPS[0]
        self.assertEqual(init["argv"][:3], ["id", "human", "init"])
        fields = output_fields(init["output"])
        self.assertLessEqual({"id", "did_key"}, fields)
        self.assertIn("workspace_id", all_output_fields())
        self.assertNotIn("workspace_id", fields)

    def test_what_the_attendee_sees_is_the_native_clients_text(self):
        source = native_source()
        for step in lane.PERSON_STEPS:
            texts = list(step["sees"])
            if step["signs"]:
                texts.append(step["signs"]["operation"])
            for text in texts:
                for literal in PLACEHOLDER.split(text)[::2]:
                    literal = literal.strip(" .")
                    if literal:
                        self.assertIn(literal, source, f"{step['name']}: {text}")

    def test_the_signing_lines_are_the_native_sessions_format(self):
        source = native_source()
        for template in (lane.PERSON_UNLOCK, lane.PERSON_SIGN):
            native = PLACEHOLDER.sub(
                lambda match: "%d" if match.group(1) == "n" else "%s", template
            )
            self.assertIn(native, source, template)

    def test_only_a_person_command_opens_a_signing_session(self):
        for step in lane.PERSON_STEPS:
            if step["signs"] is not None:
                self.assertEqual(step["actor"], "person", step["name"])
                self.assertEqual(set(step["signs"]), {"operation"}, step["name"])


class FilledPersonStepTests(unittest.TestCase):
    def test_a_step_is_filled_from_the_values_known_so_far(self):
        step = lane.PERSON_STEPS[2]
        values = dict(
            person="did:aw:P",
            domain="customer.test",
            person_invitation="inv-1",
            person_request_file="/run/req.json",
        )
        filled = lane.filled_person_step(step, values)
        self.assertEqual(
            filled["argv"],
            [
                "id",
                "parent",
                "request",
                "--human",
                "did:aw:P",
                "--human-domain",
                "customer.test",
                "--root-parent",
                "--invitation-id",
                "inv-1",
                "--out",
                "/run/req.json",
                "--json",
            ],
        )
        self.assertEqual(filled["operation"], "aweb id parent")
        self.assertEqual(filled["name"], step["name"])
        self.assertEqual(step["argv"][4], "{person}", "the step itself is unchanged")

    def test_a_value_not_yet_known_is_refused_by_name(self):
        with self.assertRaisesRegex(KeyError, "person_invitation"):
            lane.filled_person_step(
                lane.PERSON_STEPS[2],
                dict(
                    person="did:aw:P", domain="customer.test", person_request_file="/r"
                ),
            )

    def test_a_value_is_one_argument_whatever_it_holds(self):
        filled = lane.filled_person_step(
            lane.PERSON_STEPS[1],
            dict(root_home="/h", domain="d", person_name="{domain} and more"),
        )
        self.assertIn("{domain} and more", filled["argv"])


class PersonStepsParseTests(unittest.TestCase):
    """Each step's arguments, with example values, parse against the head's aweb."""

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.aweb = Path(cls.directory.name) / "aweb"
        subprocess.run(
            ["go", "build", "-o", str(cls.aweb), "./cmd/aweb"],
            cwd=ROOT / "cli/go/aweb",
            check=True,
            capture_output=True,
            timeout=600,
        )

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def test_every_steps_arguments_parse(self):
        values = example_values()
        env = {"PATH": os.environ["PATH"], "HOME": self.directory.name}
        for step in lane.PERSON_STEPS:
            argv = lane.filled_person_step(step, values)["argv"]
            result = subprocess.run(
                [str(self.aweb), *argv, "--help"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                result.returncode, 0, f"{step['name']}: {argv}: {result.stderr}"
            )
            self.assertNotIn("unknown", result.stderr, step["name"])


if __name__ == "__main__":
    unittest.main()

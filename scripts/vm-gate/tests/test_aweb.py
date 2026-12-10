import unittest
from vm_gate import aweb
from vm_gate.aweb import command
from vm_gate.errors import Refused

ALL = "static checks user-paths unit artifacts integration"


class AwebAdapterTests(unittest.TestCase):
    def test_train_reproduces_mac_command_without_profile_override(self):
        self.assertEqual(
            command(intent="train"),
            "AWEB_CANDIDATE_STAGES='" + ALL + "' make candidate-gate",
        )

    def test_unknown_duplicate_or_reordered_stages_refuse_before_allocation(self):
        for stages in ["unknown", "checks checks", "unit checks", ""]:
            with self.subTest(stages=stages), self.assertRaises(Refused):
                command(stages=stages)

    def test_train_cannot_be_a_partial_or_focused_gate(self):
        with self.assertRaises(Refused):
            command(intent="train", stages="unit")
        with self.assertRaises(Refused):
            command(intent="train", focused="true")


if __name__ == "__main__":
    unittest.main()


class HeadStagesTests(unittest.TestCase):
    """A head's complete candidate stage list is its own two literal declarations, read, never executed."""

    LEGACY = "static checks user-paths unit artifacts integration"
    INSTALLED = "static checks user-paths installed-journeys unit artifacts integration"

    def reader(self, suite, wrapper):
        files = {
            "scripts/candidate-suite.sh": f'all_stages="{suite}"\ncase x in esac\n'
            if suite is not None
            else "",
            "scripts/candidate-docker-gate.sh": f'CANDIDATE_STAGES="{wrapper}"\n'
            if wrapper is not None
            else "",
        }
        return lambda path: files[path]

    def test_a_legacy_head_keeps_six_and_an_installed_head_has_seven_in_order(self):
        self.assertEqual(
            aweb.head_stages(self.reader(self.LEGACY, self.LEGACY)), aweb.STAGES
        )
        self.assertEqual(
            aweb.head_stages(self.reader(self.INSTALLED, self.INSTALLED)),
            tuple(self.INSTALLED.split()),
        )

    def test_a_missing_duplicate_disagreeing_unknown_or_disordered_declaration_is_refused(
        self,
    ):
        bad = (
            self.reader(None, self.LEGACY),
            self.reader(self.LEGACY, self.INSTALLED),
            self.reader("static checks nightly", "static checks nightly"),
            self.reader("static static", "static static"),
            self.reader("checks static", "checks static"),
            self.reader("", ""),
        )
        for read in bad:
            with self.assertRaises(Refused):
                aweb.head_stages(read)
        twice = {
            "scripts/candidate-suite.sh": f'all_stages="{self.LEGACY}"\nall_stages="{self.LEGACY}"\n',
            "scripts/candidate-docker-gate.sh": f'CANDIDATE_STAGES="{self.LEGACY}"\n',
        }
        with self.assertRaises(Refused):
            aweb.head_stages(lambda path: twice[path])

        def unreadable(path):
            raise RuntimeError("no such path at the head")

        with self.assertRaises(Refused):
            aweb.head_stages(unreadable)

    def test_train_runs_the_head_s_complete_list_and_refuses_an_incomplete_one(self):
        head = tuple(self.INSTALLED.split())
        self.assertEqual(
            aweb.command(intent="train", head=head),
            f"AWEB_CANDIDATE_STAGES='{self.INSTALLED}' make candidate-gate",
        )
        self.assertEqual(
            aweb.command(intent="train", head=aweb.STAGES),
            f"AWEB_CANDIDATE_STAGES='{self.LEGACY}' make candidate-gate",
        )
        with self.assertRaises(Refused):
            aweb.command(intent="train", stages=self.LEGACY, head=head)

    def test_a_branch_selection_is_a_subset_of_the_head_in_its_order(self):
        head = tuple(self.INSTALLED.split())
        self.assertEqual(
            aweb.command(stages="user-paths installed-journeys", head=head),
            "AWEB_CANDIDATE_STAGES='user-paths installed-journeys' make candidate-gate",
        )
        with self.assertRaises(Refused):
            aweb.command(stages="installed-journeys", head=aweb.STAGES)
        self.assertEqual(aweb.selected(None, None, head), head)
        self.assertEqual(aweb.selected("static", None, head), ("static",))
        self.assertEqual(aweb.selected(None, "make test-cli", head), ())


class SelectorBindingTests(unittest.TestCase):
    """Each selector has exactly one binding, and it is the supported literal: any other assignment, in any
    spelling, refuses rather than being ignored. Nothing is evaluated."""

    SIX = "static checks user-paths unit artifacts integration"
    SEVEN = "static checks user-paths installed-journeys unit artifacts integration"

    def read(self, suite_extra="", wrapper_extra=""):
        files = {
            "scripts/candidate-suite.sh": f'all_stages="{self.SIX}"\n{suite_extra}',
            "scripts/candidate-docker-gate.sh": f'CANDIDATE_STAGES="{self.SIX}"\n{wrapper_extra}',
        }
        return lambda path: files[path]

    def test_one_literal_binding_each_is_read(self):
        self.assertEqual(aweb.head_stages(self.read()), tuple(self.SIX.split()))
        self.assertEqual(
            aweb.head_stages(
                self.read(
                    "for stage in $all_stages; do :; done\n",
                    'REQUESTED="${STAGES:-$CANDIDATE_STAGES}"\nAWEB_CANDIDATE_STAGES=x\n',
                )
            ),
            tuple(self.SIX.split()),
        )

    def test_any_other_binding_refuses(self):
        for name, extra in (
            ("all_stages", f"all_stages='{self.SEVEN}'\n"),
            ("all_stages", f"export all_stages='{self.SEVEN}'\n"),
            ("all_stages", " all_stages+=' installed-journeys'\n"),
            ("all_stages", "x=1; all_stages=$other\n"),
            ("all_stages", "declare -g all_stages\n"),
            ("all_stages", "read -r all_stages < file\n"),
            ("CANDIDATE_STAGES", f"CANDIDATE_STAGES='{self.SEVEN}'\n"),
            ("CANDIDATE_STAGES", f'export CANDIDATE_STAGES="{self.SEVEN}"\n'),
            ("CANDIDATE_STAGES", "printf -v CANDIDATE_STAGES '%s' x\n"),
            ("CANDIDATE_STAGES", "readonly CANDIDATE_STAGES\n"),
            ("all_stages", f"all_stages[0]='{self.SEVEN}'\n"),
            ("CANDIDATE_STAGES", f"CANDIDATE_STAGES[0]='{self.SEVEN}'\n"),
            ("all_stages", "eval all_stages=x\n"),
            ("CANDIDATE_STAGES", "echo ${!CANDIDATE_STAGES}\n"),
        ):
            read = self.read(
                extra if name == "all_stages" else "",
                extra if name != "all_stages" else "",
            )
            with self.assertRaises(Refused, msg=extra):
                aweb.head_stages(read)

    def test_an_undecodable_contract_refuses(self):
        with self.assertRaises(Refused):
            aweb.head_stages(lambda path: b"\xff\xfe".decode("utf-8"))


class NamedStagesTests(unittest.TestCase):
    """A head may declare stages that run only when a selection names them, in its suite and wrapper alike."""

    SIX = "static checks user-paths unit artifacts integration"

    def reader(self, suite, wrapper):
        def lines(default, name, named):
            named = f'{name}="{named}"\necho "${name}"\n' if named is not None else ""
            return f'{default}="{self.SIX}"\n{named}'

        files = {
            "scripts/candidate-suite.sh": lines("all_stages", "named_stages", suite),
            "scripts/candidate-docker-gate.sh": lines(
                "CANDIDATE_STAGES", "NAMED_STAGES", wrapper
            ),
        }
        return lambda path: files[path]

    def test_a_head_that_declares_none_has_none(self):
        self.assertEqual(aweb.named_stages(self.reader(None, None), aweb.STAGES), ())

    def test_a_named_stage_is_outside_the_heads_complete_list(self):
        read = self.reader("installed-journeys", "installed-journeys")
        self.assertEqual(aweb.head_stages(read), aweb.STAGES)
        self.assertEqual(aweb.named_stages(read, aweb.STAGES), ("installed-journeys",))

    def test_a_one_sided_unknown_duplicate_empty_or_already_complete_list_is_refused(
        self,
    ):
        for suite, wrapper in (
            ("installed-journeys", None),
            (None, "installed-journeys"),
            ("nightly", "nightly"),
            ("installed-journeys installed-journeys",) * 2,
            ("unit", "unit"),
            ("", ""),
        ):
            with self.subTest(suite=suite, wrapper=wrapper):
                with self.assertRaises(Refused):
                    aweb.named_stages(self.reader(suite, wrapper), aweb.STAGES)

    def test_it_runs_only_when_named(self):
        named = ("installed-journeys",)
        self.assertEqual(command(named=named), "make candidate-gate")
        self.assertEqual(
            command(stages="installed-journeys", named=named),
            "AWEB_CANDIDATE_STAGES=installed-journeys make candidate-gate",
        )
        self.assertEqual(
            command(stages="user-paths installed-journeys unit", named=named),
            "AWEB_CANDIDATE_STAGES='user-paths installed-journeys unit' make candidate-gate",
        )
        with self.assertRaises(Refused):
            command(stages="unit installed-journeys", named=named)

    def test_a_train_is_the_heads_complete_list_and_takes_no_named_stage(self):
        named = ("installed-journeys",)
        self.assertEqual(
            command(intent="train", named=named),
            f"AWEB_CANDIDATE_STAGES='{self.SIX}' make candidate-gate",
        )
        with self.assertRaises(Refused):
            command(intent="train", stages="installed-journeys", named=named)

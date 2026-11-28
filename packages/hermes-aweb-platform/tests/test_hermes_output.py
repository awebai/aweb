"""The suite's Hermes-output assertions; needs no Hermes."""

import logging
import tempfile
import time
import unittest
from pathlib import Path

from hermes_output import HermesTestCase, SCRATCH_PRUNE_STAMP, prepare_hermes_home


def run_case(body):
    class Case(HermesTestCase):
        async def test_body(self):
            body()

    result = unittest.TestResult()
    Case("test_body").run(result)
    return result


class HermesOutputTests(unittest.TestCase):
    def test_host_dependent_records_pass_present_or_absent(self):
        def host_dependent():
            logging.getLogger("asyncio").warning(
                "Executing %s took %.3f seconds", "<Task>", 0.2
            )
            logging.getLogger("hermes_state").warning(
                "deleted-WAL holder scan timed out after %.1fs for %s; continuing fail-open",
                5.0,
                "/tmp/state.db",
            )

        for body in (host_dependent, lambda: None):
            with self.subTest(body=body):
                result = run_case(body)
                self.assertEqual(result.errors + result.failures, [])

    def test_any_other_record_on_those_loggers_fails(self):
        for name, message in (
            ("asyncio", "Task exception was never retrieved"),
            ("hermes_state", "state.db is locked"),
            ("asyncio", "Executing a step took too long"),
        ):
            with self.subTest(name=name, message=message):
                result = run_case(lambda: logging.getLogger(name).warning(message))
                problems = result.errors + result.failures
                self.assertEqual(len(problems), 1)
                self.assertIn(f"{name}:WARNING:{message}", problems[0][1])

    def test_loggers_are_restored_after_the_test(self):
        before = [
            (logging.getLogger(n).propagate, list(logging.getLogger(n).handlers))
            for n in ("asyncio", "hermes_state")
        ]
        run_case(lambda: None)
        after = [
            (logging.getLogger(n).propagate, list(logging.getLogger(n).handlers))
            for n in ("asyncio", "hermes_state")
        ]
        self.assertEqual(after, before)

    def test_prepared_home_has_a_fresh_prune_stamp(self):
        with tempfile.TemporaryDirectory() as home:
            prepare_hermes_home(home)
            stamp = Path(home) / SCRATCH_PRUNE_STAMP
            self.assertEqual(stamp, Path(home, "cache", "scratch", ".last_prune"))
            self.assertLess(time.time() - stamp.stat().st_mtime, 60)


if __name__ == "__main__":
    unittest.main()

"""What Hermes itself writes while these tests run, held to exact assertions.

The suite runs on Hermes at HERMES_SOURCE_SHA, the revision the aweb Makefile
pins for make test-hermes-platform. The names below come from that revision.
"""

import logging
import unittest
from pathlib import Path

HERMES_SOURCE_SHA = "3b421578588243f920886e6fe79a6faa87ea026e"

# hermes_constants._SCRATCH_PRUNE_STAMP at HERMES_SOURCE_SHA.
SCRATCH_PRUNE_STAMP = Path("cache") / "scratch" / ".last_prune"

# The two records whose presence depends on the host, not on the code under
# test: asyncio's debug-mode report of a step that blocked the loop, and the
# deleted-WAL holder scan that walks every process on the host when Hermes
# opens its state database and gives up after a fixed time.
HOST_DEPENDENT_RECORDS = {
    ("asyncio", "Executing %s took %.3f seconds"),
    (
        "hermes_state",
        "deleted-WAL holder scan timed out after %.1fs for %s; continuing fail-open",
    ),
}


def prepare_hermes_home(home):
    """Make *home* a Hermes home whose hourly scratch prune is not due.

    Importing Hermes's gateway prunes ``<home>/cache/scratch`` in a detached
    child process unless the stamp is under an hour old, and keeps no handle
    on the child, which the test process reports as a leaked subprocess.
    """
    stamp = Path(home) / SCRATCH_PRUNE_STAMP
    stamp.parent.mkdir(parents=True, exist_ok=True)
    stamp.touch()
    return home


class _Records(logging.Handler):
    def __init__(self):
        super().__init__(logging.WARNING)
        self.records = []

    def emit(self, record):
        self.records.append(record)


class HermesTestCase(unittest.IsolatedAsyncioTestCase):
    """Fails a test on any asyncio or hermes_state warning outside the host-dependent pair.

    Both records may be absent. Every other record on those loggers fails the
    test, and records on other loggers are left to the test's own assertLogs.
    """

    def setUp(self):
        super().setUp()
        records = _Records()
        for name in sorted({name for name, _ in HOST_DEPENDENT_RECORDS}):
            logger = logging.getLogger(name)
            propagate = logger.propagate
            logger.addHandler(records)
            logger.propagate = False
            self.addCleanup(setattr, logger, "propagate", propagate)
            self.addCleanup(logger.removeHandler, records)
        self.addCleanup(self._assert_host_dependent_only, records)

    def _assert_host_dependent_only(self, records):
        unexpected = [
            f"{r.name}:{r.levelname}:{r.getMessage()}"
            for r in records.records
            if (r.name, r.msg) not in HOST_DEPENDENT_RECORDS
        ]
        self.assertEqual(unexpected, [], "unexpected Hermes or asyncio output")

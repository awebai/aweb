"""What Hermes itself writes while these tests run, held to exact assertions.

The suite runs on Hermes at HERMES_SOURCE_SHA, the revision the aweb Makefile
pins for make test-hermes-platform. The names below come from that revision.
"""

import logging
import os
import tempfile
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


_process_home = None


def use_temp_hermes_home():
    """Point this process's HERMES_HOME at a prepared temporary home.

    Hermes acts on HERMES_HOME as soon as it is imported, and creates its
    whole home on first use, so a test module calls this before its first
    Hermes import. The home lasts as long as the process, and tests that set
    their own HERMES_HOME still do.
    """
    global _process_home
    if _process_home is None:
        _process_home = tempfile.TemporaryDirectory(prefix="aweb-hermes-process-")
        prepare_hermes_home(_process_home.name)
    os.environ["HERMES_HOME"] = _process_home.name
    return _process_home.name


def _is_host_dependent(record):
    """One of the two exact shapes: a plain WARNING with no exception or stack."""
    return (
        (record.name, record.msg) in HOST_DEPENDENT_RECORDS
        and record.levelno == logging.WARNING
        and record.exc_info is None
        and record.stack_info is None
    )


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
            if not _is_host_dependent(r)
        ]
        self.assertEqual(unexpected, [], "unexpected Hermes or asyncio output")
